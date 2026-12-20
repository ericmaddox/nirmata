use nirmata_model::{
    extract_content_tool_call, repair::is_chatter_handoff_assignment, repair_tool_call_json,
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn repair_tool_call_json_never_panics_and_emits_valid_json(raw in ".*") {
        if let Ok((val, _was_repaired)) = repair_tool_call_json(&raw) {
            let serialized = serde_json::to_string(&val).expect("repaired Value must serialize");
            let reparsed: serde_json::Value =
                serde_json::from_str(&serialized).expect("serialized Value must reparse");
            prop_assert_eq!(val, reparsed);
        }
    }

    #[test]
    fn extract_content_tool_call_and_chatter_filter_never_panic(raw in ".*") {
        let registered = vec![
            "handoff".to_string(),
            "python".to_string(),
            "file_write".to_string(),
        ];
        let _ = extract_content_tool_call(&raw, &registered);
        let _ = is_chatter_handoff_assignment(&raw);
    }
}
