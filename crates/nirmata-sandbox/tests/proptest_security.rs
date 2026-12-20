use std::path::Path;

use nirmata_sandbox::validate_seatbelt_path;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn seatbelt_path_validator_rejects_injection_characters(
        prefix in "/[a-zA-Z0-9_/-]{1,20}",
        bad_char in prop_oneof![
            Just('"'),
            Just('\\'),
            Just('\n'),
            Just('\r'),
            Just('\0'),
            Just('('),
            Just(')'),
        ],
        suffix in "[a-zA-Z0-9_.-]{0,12}",
    ) {
        let injected = format!("{prefix}{bad_char}{suffix}");
        let result = validate_seatbelt_path(Path::new(&injected));
        // Double quotes, backslashes, newlines, carriage returns, and NUL bytes must always be rejected.
        if matches!(bad_char, '"' | '\\' | '\n' | '\r' | '\0') {
            prop_assert!(
                result.is_err(),
                "expected Seatbelt validator to reject injected path {:?}",
                injected
            );
        }
    }
}
