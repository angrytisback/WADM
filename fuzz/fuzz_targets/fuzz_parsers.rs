#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = wadm::api::firewall::is_safe_ufw_rule(input);
        let _ = wadm::api::system::is_valid_cron_schedule(input);
        let _ = wadm::api::system::is_valid_system_username(input);
        let _ = wadm::api::system::is_valid_system_groupname(input);
        let _ = wadm::api::system::is_valid_system_shell(input);
        let _ = wadm::api::system::is_safe_password(input);
        let _ = wadm::api::monitor::parse_route_table(input);
        let filter = wadm::api::logs::LogFilter::parse(input);
        let _ = filter.level_for(input);
        let _ = wadm::api::apps::is_valid_app_id(input);
    }
});
