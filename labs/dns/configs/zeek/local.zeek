# Minimal Zeek policy for WhiteDNS Phase 1 passive DNS lab.
# Produces newline-delimited JSON dns.log compatible with WhiteDNS PassiveIngest.

@load base/protocols/dns
@load policy/tuning/json-logs.zeek

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_EPOCH;
redef Log::default_rotation_interval = 1hr;
