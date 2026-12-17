use clap::Arg;

pub fn relayer_url<'a>() -> Arg<'a, 'a> {
    Arg::with_name("relayer_url")
        .long("relayer-url")
        .help("Relayer url. Set to empty string to disable relayer connection.")
        .takes_value(true)
}

pub fn relayer_expected_heartbeat_interval_ms<'a>() -> Arg<'a, 'a> {
    Arg::with_name("relayer_expected_heartbeat_interval_ms")
        .long("relayer-expected-heartbeat-interval-ms")
        .takes_value(true)
        .help("Interval at which the Relayer is expected to send heartbeat messages.")
        .default_value("500")
}

pub fn relayer_max_failed_heartbeats<'a>() -> Arg<'a, 'a> {
    Arg::with_name("relayer_max_failed_heartbeats")
        .long("relayer-max-failed-heartbeats")
        .takes_value(true)
        .help(
            "Maximum number of heartbeats the Relayer can miss before falling back to the normal \
             TPU pipeline.",
        )
        .default_value("3")
}

pub fn shred_receiver_address<'a>() -> Arg<'a, 'a> {
    Arg::with_name("shred_receiver_address")
        .long("shred-receiver-address")
        .value_name("SHRED_RECEIVER_ADDRESS")
        .takes_value(true)
        .multiple(true)
        .number_of_values(1)
        .help(
            "Validator will mirror this validator's own broadcast shreds to these addresses in \
             addition to normal turbine operation. Pass this option multiple times or use \
             comma-separated ip:port or host:port entries. Hostnames resolve to IPv4 addresses \
             only. Up to 32 unique addresses are allowed. Set to empty string to configure an \
             empty explicit receiver list.",
        )
}

pub fn shred_retransmit_receiver_address<'a>() -> Arg<'a, 'a> {
    Arg::with_name("shred_retransmit_receiver_address")
        .long("shred-retransmit-receiver-address")
        .value_name("SHRED_RETRANSMIT_RECEIVER_ADDRESS")
        .takes_value(true)
        .multiple(true)
        .number_of_values(1)
        .help(
            "Validator will mirror TVU retransmit-stage shreds to these addresses in addition to \
             normal turbine operation. This applies only to shreds that enter retransmit; it does \
             not mirror this validator's own leader broadcast path. Pass this option multiple \
             times or use comma-separated ip:port or host:port entries. Hostnames resolve to IPv4 \
             addresses only. Up to 32 unique addresses are allowed. Set to empty string to \
             disable.",
        )
}
