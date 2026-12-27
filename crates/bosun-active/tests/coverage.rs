#![allow(clippy::unwrap_used)]
//! The coverage matrix: every registered check names a test that finds it against a planted target and a test that
//! proves its safe twin stays quiet. A new check without both fails here, and a test that is renamed or deleted
//! fails here instead of silently leaving a check unproven.
//!
//! This is the tested-against-a-hand-built-route side only. Which checks are measured against real applications
//! is `bench/` and its per-class report; the two are kept apart on purpose.

use bosun_active::CHECKS;

/// A test file: its name and its text.
const FILES: &[(&str, &str)] = &[
    ("core_checks", include_str!("core_checks.rs")),
    ("more_checks", include_str!("more_checks.rs")),
    ("oast", include_str!("oast.rs")),
    ("timing", include_str!("timing.rs")),
    ("testbed", include_str!("testbed.rs")),
    ("sqli_fingerprint", include_str!("sqli_fingerprint.rs")),
    ("custom_yaml", include_str!("custom_yaml.rs")),
    ("secure_testbed", include_str!("secure_testbed.rs")),
    ("access", include_str!("../../bosun-api/tests/access.rs")),
    (
        "discover_stage",
        include_str!("../../bosun-api/tests/discover_stage.rs"),
    ),
    (
        "real_browser",
        include_str!("../../bosun-browser/tests/real_browser.rs"),
    ),
];

/// `(check, test that finds it, test that shows its twin quiet)`, each as `file::function`.
const MATRIX: &[(&str, &str, &str)] = &[
    (
        "active-ssi",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
    ),
    (
        "active-el-injection",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
    ),
    (
        "active-xslt",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
    ),
    (
        "active-parameter-pollution",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
    ),
    (
        "active-mail-injection",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
    ),
    (
        "active-csv-injection",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
        "core_checks::includes_expressions_and_stylesheets_run_by_the_server_are_found_and_not_in_the_twins",
    ),
    (
        "active-mass-assignment",
        "core_checks::a_field_that_grants_rights_is_reported_when_the_request_can_set_it",
        "core_checks::a_field_that_grants_rights_is_reported_when_the_request_can_set_it",
    ),
    (
        "active-predictable-session",
        "core_checks::session_ids_that_count_up_are_reported_and_scattered_ones_are_not",
        "core_checks::session_ids_that_count_up_are_reported_and_scattered_ones_are_not",
    ),
    (
        "active-http-methods",
        "core_checks::risky_methods_and_open_consoles_are_reported_once_and_not_their_lookalikes",
        "core_checks::risky_methods_and_open_consoles_are_reported_once_and_not_their_lookalikes",
    ),
    (
        "active-exposed-console",
        "core_checks::risky_methods_and_open_consoles_are_reported_once_and_not_their_lookalikes",
        "core_checks::risky_methods_and_open_consoles_are_reported_once_and_not_their_lookalikes",
    ),
    (
        "active-code-injection",
        "core_checks::code_injection_is_found_and_not_by_a_calculator",
        "core_checks::code_injection_is_found_and_not_by_a_calculator",
    ),
    (
        "active-exposed-file",
        "discover_stage::a_scan_finds_unlinked_files_and_leaves_sign_out_alone",
        "discover_stage::discovery_adds_nothing_where_every_path_answers_and_is_off_unless_asked",
    ),
    (
        "active-default-credentials",
        "core_checks::login_weaknesses_are_found_and_not_on_the_hardened_twin",
        "core_checks::login_weaknesses_are_found_and_not_on_the_hardened_twin",
    ),
    (
        "active-user-enumeration",
        "core_checks::login_weaknesses_are_found_and_not_on_the_hardened_twin",
        "core_checks::login_weaknesses_are_found_and_not_on_the_hardened_twin",
    ),
    (
        "active-no-lockout",
        "core_checks::login_weaknesses_are_found_and_not_on_the_hardened_twin",
        "core_checks::without_a_second_account_no_account_is_hammered",
    ),
    (
        "active-csrf",
        "core_checks::a_change_with_no_token_and_a_cross_site_cookie_is_reported_and_not_the_twins",
        "core_checks::a_change_with_no_token_and_a_cross_site_cookie_is_reported_and_not_the_twins",
    ),
    (
        "active-nosqli",
        "core_checks::nosql_operators_are_found_in_queries_and_json_and_not_in_the_twins",
        "core_checks::nosql_operators_are_found_in_queries_and_json_and_not_in_the_twins",
    ),
    (
        "active-rfi",
        "core_checks::remote_file_inclusion_is_found_when_the_data_runs_and_not_in_the_twin",
        "core_checks::remote_file_inclusion_is_found_when_the_data_runs_and_not_in_the_twin",
    ),
    (
        "active-broken-access",
        "access::a_signed_in_scan_reports_what_a_visitor_and_a_second_account_can_reach",
        "access::a_signed_in_scan_reports_what_a_visitor_and_a_second_account_can_reach",
    ),
    (
        "active-missing-auth",
        "access::a_signed_in_scan_reports_what_a_visitor_and_a_second_account_can_reach",
        "access::a_signed_in_scan_reports_what_a_visitor_and_a_second_account_can_reach",
    ),
    (
        "active-cache-deception",
        "core_checks::cache_deception_is_found_for_a_signed_in_page_and_not_in_the_private_twin",
        "core_checks::cache_deception_is_found_for_a_signed_in_page_and_not_in_the_private_twin",
    ),
    (
        "active-cache-poisoning",
        "core_checks::cache_poisoning_is_found_and_not_in_the_keyed_twin",
        "core_checks::cache_poisoning_is_found_and_not_in_the_keyed_twin",
    ),
    (
        "active-client-side-desync",
        "real_browser::client_side_desync_finds_the_server_that_leaves_the_body_and_not_its_twin",
        "real_browser::client_side_desync_finds_the_server_that_leaves_the_body_and_not_its_twin",
    ),
    (
        "active-cmd-injection",
        "core_checks::command_injection_is_found_by_echo_and_by_time_and_not_in_the_twin",
        "core_checks::command_injection_is_found_by_echo_and_by_time_and_not_in_the_twin",
    ),
    (
        "active-cmdi-oast",
        "oast::blind_command_injection_is_found_and_the_twin_is_quiet",
        "oast::blind_command_injection_is_found_and_the_twin_is_quiet",
    ),
    (
        "active-cors",
        "core_checks::cors_misconfiguration_is_found_and_not_in_the_safe_endpoints",
        "core_checks::cors_misconfiguration_is_found_and_not_in_the_safe_endpoints",
    ),
    (
        "active-crlf-injection",
        "core_checks::crlf_injection_is_found_and_not_in_the_twin",
        "core_checks::crlf_injection_is_found_and_not_in_the_twin",
    ),
    (
        "active-custom-yaml",
        "custom_yaml::an_insertion_point_request_runs_once_per_point_and_finds_only_the_unescaped_one",
        "custom_yaml::an_insertion_point_request_runs_once_per_point_and_finds_only_the_unescaped_one",
    ),
    (
        "active-deserialization",
        "more_checks::deserialization_indicators_are_found_and_not_in_the_twin",
        "more_checks::deserialization_indicators_are_found_and_not_in_the_twin",
    ),
    (
        "active-dns-rebinding-oast",
        "oast::a_server_that_answers_for_any_host_is_open_to_rebinding_and_the_host_checking_twin_is_quiet",
        "oast::a_server_that_answers_for_any_host_is_open_to_rebinding_and_the_host_checking_twin_is_quiet",
    ),
    (
        "active-dom-xss",
        "real_browser::dom_xss_finds_the_sinks_the_testbed_plants_and_not_their_safe_twins",
        "real_browser::dom_xss_finds_the_sinks_the_testbed_plants_and_not_their_safe_twins",
    ),
    (
        "active-file-upload",
        "more_checks::upload_is_destructive_off_by_default_and_found_when_named",
        "more_checks::upload_is_destructive_off_by_default_and_found_when_named",
    ),
    (
        "active-graphql",
        "more_checks::graphql_issues_are_found_and_not_in_the_twin",
        "more_checks::graphql_depth_and_cost_limits_stay_quiet_in_the_twin",
    ),
    (
        "active-host-header",
        "core_checks::host_header_attack_is_found_and_not_in_the_twin",
        "core_checks::host_header_attack_is_found_and_not_in_the_twin",
    ),
    (
        "active-jwt",
        "more_checks::jwt_weak_secret_none_and_unverified_signature_are_found_and_not_in_the_twin",
        "more_checks::jwt_weak_secret_none_and_unverified_signature_are_found_and_not_in_the_twin",
    ),
    (
        "active-jwt-jku-oast",
        "oast::jwt_jku_header_is_fetched_by_the_planted_target_and_not_by_the_twin",
        "oast::jwt_jku_header_is_fetched_by_the_planted_target_and_not_by_the_twin",
    ),
    (
        "active-ldap-injection",
        "testbed::ldap_injection_is_found_by_error_and_by_wildcard_and_not_on_echo",
        "testbed::ldap_injection_is_found_by_error_and_by_wildcard_and_not_on_echo",
    ),
    (
        "active-oauth-authorization",
        "core_checks::the_oauth_authorization_request_is_checked_for_state_pkce_and_response_type",
        "core_checks::the_oauth_authorization_request_is_checked_for_state_pkce_and_response_type",
    ),
    (
        "active-oauth-redirect-uri",
        "core_checks::oauth_redirect_uri_is_found_when_unchecked_or_checked_by_prefix_and_not_when_exact",
        "core_checks::oauth_redirect_uri_is_found_when_unchecked_or_checked_by_prefix_and_not_when_exact",
    ),
    (
        "active-oidc-config",
        "core_checks::the_openid_provider_document_is_read_once_and_its_weak_options_reported",
        "core_checks::the_openid_provider_document_is_read_once_and_its_weak_options_reported",
    ),
    (
        "active-open-redirect",
        "core_checks::open_redirect_is_found_and_not_in_the_twin",
        "core_checks::open_redirect_is_found_and_not_in_the_twin",
    ),
    (
        "active-path-traversal",
        "core_checks::path_traversal_is_found_and_not_in_the_twins",
        "core_checks::path_traversal_is_found_and_not_in_the_twins",
    ),
    (
        "active-prototype-pollution",
        "more_checks::prototype_pollution_is_found_and_not_in_the_twin",
        "more_checks::prototype_pollution_is_found_and_not_in_the_twin",
    ),
    (
        "active-race-condition",
        "core_checks::a_race_on_a_single_use_action_is_found_and_the_atomic_twin_is_quiet",
        "core_checks::a_race_on_a_single_use_action_is_found_and_the_atomic_twin_is_quiet",
    ),
    (
        "active-request-smuggling",
        "core_checks::request_smuggling_is_found_when_front_and_back_end_disagree",
        "secure_testbed::http2_downgrade_smuggling_is_found_by_timing_and_a_server_that_does_not_downgrade_is_quiet",
    ),
    (
        "active-session",
        "more_checks::session_cookie_flags_and_fixation_are_found_and_not_in_the_twin",
        "more_checks::session_cookie_flags_and_fixation_are_found_and_not_in_the_twin",
    ),
    (
        "active-sqli-boolean",
        "core_checks::boolean_blind_sqli_is_found_and_not_in_the_twins",
        "core_checks::boolean_blind_sqli_is_found_and_not_in_the_twins",
    ),
    (
        "active-sqli-error",
        "core_checks::sqli_is_found_in_a_page_that_echoes_the_query",
        "core_checks::sql_injection_is_found_when_the_page_hides_the_error_and_not_when_it_rejects_every_quote",
    ),
    (
        "active-sqli-fingerprint",
        "sqli_fingerprint::error_based_names_the_dbms_version_database_and_user",
        "sqli_fingerprint::the_safe_twins_stay_quiet",
    ),
    (
        "active-sqli-oast",
        "oast::blind_sql_injection_is_found_and_the_twin_is_quiet",
        "oast::blind_sql_injection_is_found_and_the_twin_is_quiet",
    ),
    (
        "active-sqli-time",
        "core_checks::time_based_sqli_is_found_and_not_in_the_twins",
        "core_checks::time_based_sqli_is_found_and_not_in_the_twins",
    ),
    (
        "active-ssrf-oast",
        "oast::blind_ssrf_is_found_through_lookout_and_the_twin_is_quiet",
        "oast::blind_ssrf_is_found_through_lookout_and_the_twin_is_quiet",
    ),
    (
        "active-ssti",
        "core_checks::template_injection_is_found_and_not_in_the_twins",
        "core_checks::template_injection_is_found_and_not_in_the_twins",
    ),
    (
        "active-timing-hint",
        "timing::a_point_that_takes_longer_with_a_quote_is_hinted_and_noise_and_a_steady_page_are_not",
        "timing::a_hint_is_never_a_finding",
    ),
    (
        "active-tls",
        "more_checks::tls_configuration_problems_are_found_and_not_on_a_good_server",
        "more_checks::tls_configuration_problems_are_found_and_not_on_a_good_server",
    ),
    (
        "active-xpath-injection",
        "testbed::xpath_injection_is_found_by_error_and_by_condition_and_not_on_echo_or_sql_pages",
        "testbed::xpath_injection_is_found_by_error_and_by_condition_and_not_on_echo_or_sql_pages",
    ),
    (
        "active-xss-blind",
        "oast::blind_xss_is_found_when_named_and_only_firm",
        "oast::blind_xss_saves_data_so_it_is_off_unless_named",
    ),
    (
        "active-xss-reflected",
        "core_checks::reflected_xss_is_found_by_the_character_the_context_needs",
        "testbed::finds_the_planted_issues_and_nothing_in_the_safe_twins",
    ),
    (
        "active-xss-stored",
        "core_checks::stored_xss_is_destructive_off_by_default_and_found_when_named",
        "core_checks::stored_xss_is_destructive_off_by_default_and_found_when_named",
    ),
    (
        "active-xxe",
        "more_checks::xxe_is_found_by_file_read_and_by_error_and_not_in_the_twin",
        "more_checks::wider_xxe_finds_xinclude_parameter_entities_and_a_content_type_switch_and_not_the_twin",
    ),
    (
        "active-xxe-oast",
        "oast::blind_xxe_is_found_and_the_twin_is_quiet",
        "oast::wider_blind_xxe_variants_are_found_each_on_its_own_target_and_the_twins_are_quiet",
    ),
];

fn exists(path: &str) -> bool {
    let (file, name) = path.split_once("::").unwrap();
    let Some((_, text)) = FILES.iter().find(|(f, _)| *f == file) else {
        return false;
    };
    text.contains(&format!("fn {name}("))
}

#[test]
fn every_check_has_a_test_that_finds_it_and_one_that_shows_its_twin_quiet() {
    let missing: Vec<&str> = CHECKS
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !MATRIX.iter().any(|(m, ..)| m == id))
        .collect();
    assert!(
        missing.is_empty(),
        "checks with no entry in the coverage matrix (add a found test and a safe-twin test): {missing:?}"
    );
    let stale: Vec<&str> = MATRIX
        .iter()
        .map(|(id, ..)| *id)
        .filter(|id| !CHECKS.iter().any(|(c, _)| c == id))
        .collect();
    assert!(
        stale.is_empty(),
        "matrix entries for checks that no longer exist: {stale:?}"
    );
}

#[test]
fn the_tests_the_matrix_names_exist() {
    let gone: Vec<&str> = MATRIX
        .iter()
        .flat_map(|(_, found, twin)| [*found, *twin])
        .filter(|p| !exists(p))
        .collect();
    assert!(
        gone.is_empty(),
        "tests named in the coverage matrix that do not exist: {gone:#?}"
    );
}

/// The testing guide page stays honest: a new check has to say which test it answers.
#[test]
fn every_check_is_on_the_testing_guide_page() {
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/wstg-coverage.md"
    ))
    .unwrap();
    let missing: Vec<&str> = CHECKS
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| !page.contains(&format!("`{id}`")))
        .collect();
    assert!(missing.is_empty(), "not on docs/wstg-coverage.md: {missing:?}");
}
