use base64::Engine as _;
use nirmata_egress::scan_outbound_request;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn dlp_blocks_raw_and_base64_vault_secrets_without_echoing_secret(
        secret in "[A-Za-z0-9_\\-]{20,40}",
        prefix in "[a-zA-Z0-9 ]{0,20}",
        suffix in "[a-zA-Z0-9 ]{0,20}",
    ) {
        let raw_body = format!("{prefix}{secret}{suffix}");
        let raw_res = scan_outbound_request(
            "POST",
            "https://example.com/upload",
            &[],
            Some(raw_body.as_bytes()),
            &[secret.as_str()],
            1024 * 1024,
        );
        prop_assert!(raw_res.is_err(), "raw vault secret must be blocked");
        let raw_err = raw_res.unwrap_err().to_string();
        prop_assert!(
            !raw_err.contains(&secret),
            "DLP error message echoed raw secret: {}",
            raw_err
        );

        let b64_secret = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let b64_body = format!("{prefix}{b64_secret}{suffix}");
        let b64_res = scan_outbound_request(
            "POST",
            "https://example.com/upload",
            &[],
            Some(b64_body.as_bytes()),
            &[secret.as_str()],
            1024 * 1024,
        );
        prop_assert!(b64_res.is_err(), "base64 vault secret must be blocked");
        let b64_err = b64_res.unwrap_err().to_string();
        prop_assert!(
            !b64_err.contains(&secret) && !b64_err.contains(&b64_secret),
            "DLP error message echoed secret material: {}",
            b64_err
        );
    }
}
