//! The tip programs' crank, built as the validator's `TipManager` builds it for BAM.

use {
    crate::admin_rpc::{self, Error, INVALID_PARAMS},
    log::warn,
    solana_account::Account,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::{Keypair, Signer},
    solana_pubkey::Pubkey,
    solana_rent::Rent,
    solana_sdk_ids::{system_program, sysvar},
    solana_transaction::{Transaction, versioned::VersionedTransaction},
    std::{
        io,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex,
            mpsc::{self, Receiver, Sender},
        },
        time::Duration,
    },
    tokio::sync::watch,
};

// Anchor instruction discriminators of the tip-payment and tip-distribution programs.
const INITIALIZE_DISCRIMINATOR: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];
const INITIALIZE_TIP_DISTRIBUTION_ACCOUNT_DISCRIMINATOR: [u8; 8] =
    [120, 191, 25, 182, 111, 49, 179, 55];
const CHANGE_TIP_RECEIVER_DISCRIMINATOR: [u8; 8] = [69, 99, 22, 71, 11, 231, 86, 143];
const CHANGE_BLOCK_BUILDER_DISCRIMINATOR: [u8; 8] = [134, 80, 38, 137, 165, 21, 114, 123];
/// The tip-payment program's `Config` account discriminator.
const TIP_PAYMENT_CONFIG_DISCRIMINATOR: [u8; 8] = [155, 12, 170, 224, 30, 250, 204, 130];
/// The start of the validator's `getAccount` refusal for a slot it has no bank for.
const NO_BANK: &str = "no bank for slot";
/// BundleStage's wait between polls while the tip crank could not run.
pub const CRANK_RETRY: Duration = Duration::from_millis(10);

/// A slot's tip crank: bundles of wire transactions, run in order before any other bundle.
#[derive(Debug, Default, PartialEq)]
pub struct Crank {
    pub bundles: Vec<Vec<Vec<u8>>>,
    /// The init bundle alone: the crank bundle reads what it creates, so it is asked for next.
    pub init_only: bool,
}

/// A led bank: its slot, epoch and latest blockhash.
pub type Bank = (u64, u64, [u8; 32]);

/// The validator's tip flags of the same names, with the PDAs `TipManager::new` derives.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct TipPrograms {
    tip_payment_program: Pubkey,
    tip_payment_config_pda: (Pubkey, u8),
    tip_pdas: [(Pubkey, u8); 8],
    tip_distribution_program: Pubkey,
    tip_distribution_config_pda: (Pubkey, u8),
    merkle_root_upload_authority: Pubkey,
    commission_bps: u16,
}

impl TipPrograms {
    pub fn new(
        tip_payment_program: Pubkey,
        tip_distribution_program: Pubkey,
        merkle_root_upload_authority: Pubkey,
        commission_bps: u16,
    ) -> Self {
        // Both programs seed their `Config` PDA with `CONFIG_ACCOUNT`.
        let config = |program| Pubkey::find_program_address(&[b"CONFIG_ACCOUNT"], program);
        Self {
            tip_payment_config_pda: config(&tip_payment_program),
            tip_pdas: std::array::from_fn(|index| {
                let seed = format!("TIP_ACCOUNT_{index}");
                Pubkey::find_program_address(&[seed.as_bytes()], &tip_payment_program)
            }),
            tip_distribution_config_pda: config(&tip_distribution_program),
            tip_payment_program,
            tip_distribution_program,
            merkle_root_upload_authority,
            commission_bps,
        }
    }

    /// The bundles BAM's `process_tip_programs` runs, from `TipManager`'s init and crank
    /// bundles, on the bank whose accounts `account` reads, signed by `identity` as the fee payer.
    pub fn crank(
        &self,
        identity: &Keypair,
        vote_account: &Pubkey,
        (_, epoch, blockhash): Bank,
        (block_builder, commission): &(Pubkey, u64),
        account: impl Fn(&Pubkey) -> Result<Option<Account>, Error>,
    ) -> Result<Crank, Error> {
        let rent =
            account(&sysvar::rent::id())?.ok_or(Error::AccountMissing(sysvar::rent::id()))?;
        let rent: Rent = wincode::deserialize(&rent.data).map_err(Error::Rent)?;
        // Free-rent PDAs (local clusters) are discarded by AccountsDb, so the crank can never land.
        if rent.minimum_balance(0) == 0 {
            return Ok(Crank::default());
        }
        // Anyone can derive a PDA and send it lamports, so the owner must be the program too.
        let needs_init = |account: Option<&Account>, program: &Pubkey| {
            account.is_none_or(|account| account.owner != *program)
        };
        let blockhash = Hash::new_from_array(blockhash);

        let mut init = Vec::with_capacity(2);
        let tip_payment_config = account(&self.tip_payment_config_pda.0)?;
        let init_only = needs_init(tip_payment_config.as_ref(), &self.tip_payment_program);
        if init_only {
            init.push(self.initialize_tip_payment_program_tx(identity, blockhash));
        }
        let program = &self.tip_distribution_program;
        if needs_init(
            account(&self.tip_distribution_config_pda.0)?.as_ref(),
            program,
        ) {
            init.push(self.initialize_tip_distribution_config_tx(identity, blockhash));
        }

        let mut crank = Vec::with_capacity(2);
        let tip_distribution_account = self.tip_distribution_account(vote_account, epoch);
        if needs_init(account(&tip_distribution_account.0)?.as_ref(), program) {
            crank.push(self.initialize_tip_distribution_account_tx(
                identity,
                blockhash,
                vote_account,
                tip_distribution_account,
            ));
        }
        match tip_payment_config.filter(|_| !init_only) {
            Some(config) => {
                let (tip_receiver, old_block_builder, old_commission) = self
                    .tip_payment_config(&config)
                    .ok_or(Error::TipPaymentConfig)?;
                let my_tip_receiver = tip_distribution_account.0;
                if tip_receiver != my_tip_receiver
                    || old_block_builder != *block_builder
                    || old_commission != *commission
                {
                    crank.push(self.build_change_tip_receiver_and_block_builder_tx(
                        &tip_receiver,
                        &my_tip_receiver,
                        identity,
                        blockhash,
                        &old_block_builder,
                        block_builder,
                        *commission,
                    ));
                }
            }
            None => crank.clear(),
        }

        let encode = |tx| wincode::serialize(&VersionedTransaction::from(tx));
        let bundles = [init, crank]
            .into_iter()
            .filter(|bundle| !bundle.is_empty())
            .map(|bundle| bundle.into_iter().map(encode).collect())
            .collect::<Result<_, _>>()?;
        Ok(Crank { bundles, init_only })
    }

    /// `JitoTipPaymentConfig`'s tip receiver, block builder and commission, laid out by borsh
    /// after the discriminator and before nine bumps.
    fn tip_payment_config(&self, account: &Account) -> Option<(Pubkey, Pubkey, u64)> {
        let (discriminator, data) = account.data.split_first_chunk::<8>()?;
        let (tip_receiver, data) = data.split_first_chunk::<32>()?;
        let (block_builder, data) = data.split_first_chunk::<32>()?;
        let (commission, bumps) = data.split_first_chunk::<8>()?;
        (account.owner == self.tip_payment_program
            && *discriminator == TIP_PAYMENT_CONFIG_DISCRIMINATOR
            && bumps.len() == 9)
            .then(|| {
                (
                    Pubkey::new_from_array(*tip_receiver),
                    Pubkey::new_from_array(*block_builder),
                    u64::from_le_bytes(*commission),
                )
            })
    }

    fn initialize_tip_payment_program_tx(&self, keypair: &Keypair, blockhash: Hash) -> Transaction {
        let init_ix = Instruction {
            program_id: self.tip_payment_program,
            data: [
                &INITIALIZE_DISCRIMINATOR[..],
                &[self.tip_payment_config_pda.1],
                &self.tip_pdas.map(|(_, bump)| bump),
            ]
            .concat(),
            accounts: self.accounts_with_tip_pdas(
                &[AccountMeta::new(self.tip_payment_config_pda.0, false)],
                &[
                    AccountMeta::new_readonly(system_program::id(), false),
                    AccountMeta::new(keypair.pubkey(), true),
                ],
            ),
        };
        signed(&[init_ix], keypair, blockhash)
    }

    /// Instruction accounts: `before`, the eight tip PDAs in order, then `after`.
    fn accounts_with_tip_pdas(
        &self,
        before: &[AccountMeta],
        after: &[AccountMeta],
    ) -> Vec<AccountMeta> {
        let tip_pdas = self.tip_pdas.iter();
        before
            .iter()
            .cloned()
            .chain(tip_pdas.map(|(pda, _)| AccountMeta::new(*pda, false)))
            .chain(after.iter().cloned())
            .collect()
    }

    /// This validator's `TipDistributionAccount` PDA and bump for `epoch`.
    fn tip_distribution_account(&self, vote_account: &Pubkey, epoch: u64) -> (Pubkey, u8) {
        Pubkey::find_program_address(
            &[
                b"TIP_DISTRIBUTION_ACCOUNT",
                vote_account.as_ref(),
                &epoch.to_le_bytes(),
            ],
            &self.tip_distribution_program,
        )
    }

    fn initialize_tip_distribution_config_tx(&self, kp: &Keypair, blockhash: Hash) -> Transaction {
        let ix = Instruction {
            program_id: self.tip_distribution_program,
            // authority, expired_funds_account, num_epochs_valid,
            // max_validator_commission_bps, bump
            data: [
                &INITIALIZE_DISCRIMINATOR[..],
                kp.pubkey().as_ref(),
                kp.pubkey().as_ref(),
                &10u64.to_le_bytes(),
                &10_000u16.to_le_bytes(),
                &[self.tip_distribution_config_pda.1],
            ]
            .concat(),
            accounts: vec![
                AccountMeta::new(self.tip_distribution_config_pda.0, false),
                AccountMeta::new_readonly(system_program::id(), false),
                AccountMeta::new(kp.pubkey(), true),
            ],
        };
        signed(&[ix], kp, blockhash)
    }

    fn initialize_tip_distribution_account_tx(
        &self,
        kp: &Keypair,
        blockhash: Hash,
        vote_account: &Pubkey,
        (tip_distribution_account, bump): (Pubkey, u8),
    ) -> Transaction {
        let ix = Instruction {
            program_id: self.tip_distribution_program,
            data: [
                &INITIALIZE_TIP_DISTRIBUTION_ACCOUNT_DISCRIMINATOR[..],
                self.merkle_root_upload_authority.as_ref(),
                &self.commission_bps.to_le_bytes(),
                &[bump],
            ]
            .concat(),
            accounts: vec![
                AccountMeta::new_readonly(self.tip_distribution_config_pda.0, false),
                AccountMeta::new(tip_distribution_account, false),
                AccountMeta::new_readonly(*vote_account, false),
                AccountMeta::new(kp.pubkey(), true),
                AccountMeta::new_readonly(system_program::id(), false),
            ],
        };
        signed(&[ix], kp, blockhash)
    }

    /// The program pays the tips sitting in the tip accounts to the old tip receiver before
    /// changing it.
    fn build_change_tip_receiver_and_block_builder_tx(
        &self,
        old_tip_receiver: &Pubkey,
        new_tip_receiver: &Pubkey,
        keypair: &Keypair,
        blockhash: Hash,
        old_block_builder: &Pubkey,
        block_builder: &Pubkey,
        block_builder_commission: u64,
    ) -> Transaction {
        let change_tip_ix = Instruction {
            program_id: self.tip_payment_program,
            data: CHANGE_TIP_RECEIVER_DISCRIMINATOR.to_vec(),
            accounts: self.accounts_with_tip_pdas(
                &[
                    AccountMeta::new(self.tip_payment_config_pda.0, false),
                    AccountMeta::new(*old_tip_receiver, false),
                    AccountMeta::new(*new_tip_receiver, false),
                    AccountMeta::new(*old_block_builder, false),
                ],
                &[AccountMeta::new(keypair.pubkey(), true)],
            ),
        };

        let change_block_builder_ix = Instruction {
            program_id: self.tip_payment_program,
            data: [
                &CHANGE_BLOCK_BUILDER_DISCRIMINATOR[..],
                &block_builder_commission.to_le_bytes(),
            ]
            .concat(),
            accounts: self.accounts_with_tip_pdas(
                &[
                    AccountMeta::new(self.tip_payment_config_pda.0, false),
                    // The tip receiver has just changed in the previous instruction.
                    AccountMeta::new(*new_tip_receiver, false),
                    AccountMeta::new(*old_block_builder, false),
                    AccountMeta::new(*block_builder, false),
                ],
                &[
                    AccountMeta::new(keypair.pubkey(), true),
                    // Metadata can cycle back within one blockhash. An unused read-only account
                    // makes each required crank distinct without adding an instruction or signer.
                    AccountMeta::new_readonly(Pubkey::new_from_array(rand::random()), false),
                ],
            ),
        };
        signed(
            &[change_tip_ix, change_block_builder_ix],
            keypair,
            blockhash,
        )
    }
}

/// `TipManager::runtime_transaction` without the bank: signed by `payer` as the fee payer.
fn signed(instructions: &[Instruction], payer: &Keypair, blockhash: Hash) -> Transaction {
    Transaction::new_signed_with_payer(instructions, Some(&payer.pubkey()), &[payer], blockhash)
}

/// `None` while the bank is not ready or a call broke off; both are retried.
fn tip_crank(
    path: &Path,
    tips: &TipPrograms,
    identity: &Keypair,
    bank @ (slot, ..): Bank,
    fee_info: &(Pubkey, u64),
) -> Result<Option<Crank>, Error> {
    let crank = admin_rpc::vote_account(path).and_then(|vote_account| {
        let read = |pubkey: &Pubkey| admin_rpc::account(path, pubkey, slot);
        tips.crank(identity, &vote_account, bank, fee_info, read)
    });
    match crank {
        Err(Error::Rpc {
            code: INVALID_PARAMS,
            message,
            ..
        }) if message.starts_with(NO_BANK) => Ok(None),
        Err(Error::Io(_) | Error::Closed) => Ok(None),
        Err(Error::Json(err)) if err.is_io() || err.is_eof() => Ok(None),
        crank => crank.map(Some),
    }
}

/// The tip crank of the bank asked last, from a thread of its own.
pub struct TipCranks {
    asks: Sender<Option<Bank>>,
    asked: Option<Bank>,
    /// `None` for a crank that cannot run: no block engine fee info yet, or a failed call.
    pub answers: Receiver<(Bank, Option<Crank>)>,
}

impl TipCranks {
    /// `None` withdraws the ask.
    pub fn ask(&mut self, bank: Option<Bank>) {
        if bank != self.asked {
            self.asked = bank;
            self.asks.send(bank).expect("the tip crank thread runs");
        }
    }
}

/// Builds the asked bank's crank on a thread, retried every `CRANK_RETRY` until built or withdrawn.
pub fn follow_tip_cranks(
    path: PathBuf,
    tips: TipPrograms,
    fee_info: Arc<Mutex<Option<(Pubkey, u64)>>>,
    identity: watch::Receiver<Arc<Keypair>>,
) -> io::Result<TipCranks> {
    let (asks, asked) = mpsc::channel();
    let (answer, answers) = mpsc::channel();
    std::thread::Builder::new()
        .name("schedTipCrank".to_owned())
        .spawn(move || {
            let mut wanted: Option<Bank> = None;
            loop {
                wanted = match wanted {
                    Some(_) => asked.try_iter().last().unwrap_or(wanted),
                    None => match asked.recv() {
                        Ok(ask) => ask,
                        Err(_) => return,
                    },
                };
                let Some(bank @ (slot, ..)) = wanted else {
                    continue;
                };
                let fee_info = *fee_info.lock().unwrap();
                let identity = Arc::clone(&identity.borrow());
                let crank = match fee_info
                    .map(|fee_info| tip_crank(&path, &tips, &identity, bank, &fee_info))
                {
                    Some(Ok(None)) => {
                        std::thread::sleep(CRANK_RETRY);
                        continue;
                    }
                    Some(Ok(crank)) => crank,
                    Some(Err(err)) => {
                        warn!("no bundles in slot {slot}: {err}");
                        None
                    }
                    None => {
                        warn!("no bundles in slot {slot}: no block builder fee info yet");
                        None
                    }
                };
                wanted = None;
                if answer.send((bank, crank)).is_err() {
                    return;
                }
            }
        })?;
    Ok(TipCranks {
        asks,
        asked: None,
        answers,
    })
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::admin_rpc::tests::serve,
        serde_json::{Value, json},
        solana_program_binaries::{jito_tip_distribution, jito_tip_payment, spl_programs},
        solana_runtime::{
            bank::Bank,
            genesis_utils::{GenesisConfigInfo, create_genesis_config_with_leader},
        },
    };

    #[test]
    fn the_crank_inits_the_tip_programs_then_sets_the_receiver_and_builder() {
        let identity = Keypair::new();
        let GenesisConfigInfo {
            mut genesis_config,
            voting_keypair,
            ..
        } = create_genesis_config_with_leader(1_000_000_000, &identity.pubkey(), 1_000_000_000);
        // Free rent skips the crank.
        genesis_config.rent = Rent::default();
        genesis_config.accounts.insert(
            identity.pubkey(),
            Account::empty(1_000_000_000, &system_program::id()),
        );
        genesis_config.accounts.extend(
            spl_programs(&genesis_config.rent)
                .into_iter()
                .map(|(key, account)| (key, Account::from(account))),
        );
        let (root, bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis_config);
        // Programs in the genesis become visible from the next slot.
        let bank =
            Bank::new_from_parent_with_bank_forks(&bank_forks, root.clone(), *root.leader(), 1);
        let tips = TipPrograms::new(
            Pubkey::new_from_array(*jito_tip_payment::id().as_array()),
            Pubkey::new_from_array(*jito_tip_distribution::id().as_array()),
            Pubkey::new_unique(),
            0,
        );
        let vote_account = voting_keypair.pubkey();
        let ask = (bank.slot(), bank.epoch(), bank.last_blockhash().to_bytes());
        let account = |pubkey: &Pubkey| Ok(bank.get_account(pubkey).map(Account::from));
        let block_builder = Pubkey::new_unique();
        let crank = || tips.crank(&identity, &vote_account, ask, &(block_builder, 5), account);

        // Init from fresh configs, then the crank that creates the epoch's tip distribution
        // account and sets the receiver and builder, then nothing once both landed.
        for (transactions, init_only) in [(vec![2], true), (vec![2], false), (vec![], false)] {
            let built = crank().unwrap();
            assert_eq!(
                built.bundles.iter().map(Vec::len).collect::<Vec<_>>(),
                transactions
            );
            assert_eq!(built.init_only, init_only);
            for tx in built.bundles.concat() {
                let tx = wincode::deserialize(&tx).unwrap();
                assert_eq!(bank.process_entry_transactions(vec![tx]), [Ok(())]);
            }
        }
        let config = account(&tips.tip_payment_config_pda.0).unwrap().unwrap();
        let tip_receiver = tips.tip_distribution_account(&vote_account, bank.epoch()).0;
        assert_eq!(
            tips.tip_payment_config(&config),
            Some((tip_receiver, block_builder, 5))
        );
        // Authority, expired funds account, epochs valid and max validator commission, after
        // the discriminator.
        let config = account(&tips.tip_distribution_config_pda.0)
            .unwrap()
            .unwrap();
        let validator = identity.pubkey();
        let fields = [
            validator.as_ref(),
            validator.as_ref(),
            &10u64.to_le_bytes(),
            &10_000u16.to_le_bytes(),
        ]
        .concat();
        assert_eq!(config.owner, tips.tip_distribution_program);
        assert_eq!(config.data[8..82], fields);
    }

    #[test]
    fn free_rent_leaves_the_crank_empty() {
        let key = Pubkey::new_unique;
        let tips = TipPrograms::new(key(), key(), key(), 0);
        let rent = wincode::serialize(&Rent::free()).unwrap();
        let account = |pubkey: &Pubkey| {
            Ok((*pubkey == sysvar::rent::id()).then(|| Account {
                data: rent.clone(),
                ..Account::default()
            }))
        };
        let crank = tips.crank(
            &Keypair::new(),
            &key(),
            (0, 0, [0; 32]),
            &(key(), 0),
            account,
        );
        assert_eq!(crank.unwrap(), Crank::default());
    }

    #[test]
    fn a_prefunded_tip_payment_config_still_gets_the_init_bundle() {
        let key = Pubkey::new_unique;
        let tips = TipPrograms::new(key(), key(), key(), 0);
        let rent = wincode::serialize(&Rent::default()).unwrap();
        let account = |pubkey: &Pubkey| {
            Ok(match *pubkey {
                rent_id if rent_id == sysvar::rent::id() => Some(Account {
                    data: rent.clone(),
                    ..Account::default()
                }),
                config if config == tips.tip_payment_config_pda.0 => {
                    Some(Account::empty(1, &system_program::id()))
                }
                _ => None,
            })
        };
        let crank = tips.crank(
            &Keypair::new(),
            &key(),
            (0, 0, [0; 32]),
            &(key(), 0),
            account,
        );
        let crank = crank.unwrap();
        assert!(crank.init_only);
        assert_eq!(crank.bundles.iter().map(Vec::len).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn the_tip_crank_needs_fee_info_and_is_asked_again_while_not_ready_or_cut_off() {
        let vote_account = Pubkey::new_unique();
        let rent = Account {
            lamports: 1,
            data: wincode::serialize(&Rent::default()).unwrap(),
            owner: sysvar::id(),
            executable: false,
            rent_epoch: 0,
        };
        let (path, requests) = serve("crank", move |n, request| {
            match request["method"].as_str().unwrap() {
                "validatorAdmissionTicketStatus" => {
                    json!({"result": {"vote_account": vote_account}})
                }
                _ if n == 1 => json!({"error": {
                    "code": INVALID_PARAMS,
                    "message": "no bank for slot 7",
                }}),
                _ if n == 3 => Value::Null,
                _ if request["params"][0] == json!(sysvar::rent::id()) => json!({"result": rent}),
                // Uninitialized tip programs.
                _ => json!({"result": null}),
            }
        });
        let fee_info = Arc::default();
        let tips = TipPrograms::new(
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            0,
        );
        let (_identity, identity) = watch::channel(Arc::new(Keypair::new()));
        let mut cranks =
            follow_tip_cranks(path.clone(), tips, Arc::clone(&fee_info), identity).unwrap();
        let answer = |cranks: &TipCranks| cranks.answers.recv_timeout(Duration::from_secs(5));
        cranks.ask(Some((6, 0, [0; 32])));
        assert_eq!(answer(&cranks).unwrap(), ((6, 0, [0; 32]), None));
        assert_eq!(requests.try_iter().count(), 0);
        *fee_info.lock().unwrap() = Some((Pubkey::new_unique(), 5));
        cranks.ask(Some((7, 0, [1; 32])));
        let (bank, crank) = answer(&cranks).unwrap();
        assert_eq!(bank, (7, 0, [1; 32]));
        let crank = crank.unwrap();
        assert_eq!(
            crank.bundles.iter().map(Vec::len).collect::<Vec<_>>(),
            [2],
            "the init bundle alone"
        );
        assert!(crank.init_only);
        let requests: Vec<Value> = requests.try_iter().collect();
        let methods: Vec<&str> = requests
            .iter()
            .map(|request| request["method"].as_str().unwrap())
            .collect();
        let read = ["validatorAdmissionTicketStatus", "getAccount"];
        assert_eq!(methods[..6], [read, read, read].concat());
        let rent_at_7 = serde_json::to_value((sysvar::rent::id(), 7)).unwrap();
        let reads = [1, 3, 5].map(|n| &requests[n]["params"]);
        assert_eq!(reads, [&rent_at_7; 3]);
        std::fs::remove_file(path).unwrap();
    }
}
