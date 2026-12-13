//! Command argv risk classification and blast-radius analysis.

use nirmata_core::RiskClass;
use serde::{Deserialize, Serialize};

/// Estimated blast radius of a proposed command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlastRadius {
    /// Local read-only inspection with no state changes.
    Low,
    /// Scoped workspace writes or build/test artifacts.
    Medium,
    /// Broad filesystem, permission, process, or external network impact.
    High,
    /// System-wide, irreversible, or catastrophic destructive impact.
    Critical,
}

/// Classification result for a proposed command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandClassification {
    /// Assigned risk class.
    pub risk: RiskClass,
    /// Estimated blast radius.
    pub blast_radius: BlastRadius,
    /// Human-readable explanation of the classification.
    pub reason: String,
}

/// Shell and script interpreters forbidden in restricted `argv_exec` mode (`is_shell == false`).
const SHELL_INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "powershell",
    "pwsh",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "wscript",
    "cscript",
    "mshta",
];

/// Shell metacharacter sequences forbidden in restricted `argv_exec` mode.
const SHELL_METACHARS: &[&str] = &[";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r"];

/// Checks whether `argv` violates restricted `argv_exec` rules (empty argv, null bytes,
/// shell/script interpreters, or shell metacharacters).
#[must_use]
pub fn restricted_argv_violation(argv: &[String]) -> Option<String> {
    if argv.is_empty() || argv[0].trim().is_empty() {
        return Some("empty command argv is rejected".to_string());
    }
    for arg in argv {
        if arg.contains('\0') {
            return Some("embedded null byte in argv is rejected".to_string());
        }
    }
    let bin = normalize_binary_name(&argv[0]);
    if is_shell_interpreter(&bin) {
        return Some(format!(
            "shell/script interpreter '{}' is forbidden in restricted argv_exec mode",
            argv[0]
        ));
    }
    for arg in argv {
        for meta in SHELL_METACHARS {
            if arg.contains(meta) {
                return Some(format!(
                    "shell metacharacter '{meta}' in argv is forbidden in restricted argv_exec mode"
                ));
            }
        }
    }
    None
}

/// Classifies a command `argv` into a [`RiskClass`] and [`BlastRadius`].
///
/// When `is_shell` is `false` (restricted `argv_exec` mode), shell/script interpreters
/// and shell metacharacters are rejected and escalated to [`RiskClass::Destructive`].
/// Unrecognized commands fail closed to [`RiskClass::Destructive`].
#[must_use]
pub fn classify_argv(argv: &[String], is_shell: bool) -> CommandClassification {
    if argv.is_empty() || argv[0].trim().is_empty() {
        return CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::Critical,
            reason: "empty command argv is rejected".to_string(),
        };
    }

    // Reject null bytes in any mode.
    if argv.iter().any(|a| a.contains('\0')) {
        return CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::Critical,
            reason: "embedded null byte in command argv is rejected".to_string(),
        };
    }

    if !is_shell {
        if let Some(reason) = restricted_argv_violation(argv) {
            return CommandClassification {
                risk: RiskClass::Destructive,
                blast_radius: BlastRadius::High,
                reason,
            };
        }
    }

    let bin = normalize_binary_name(&argv[0]);
    let args = &argv[1..];

    // Shell interpreters invoked in shell mode (e.g., `sh -c "..."`, `powershell -Command "..."`).
    if is_shell && is_shell_interpreter(&bin) {
        return classify_shell_wrapper(&bin, args);
    }

    // Catastrophic disk / system / destructive commands.
    if matches!(
        bin.as_str(),
        "format"
            | "mkfs"
            | "dd"
            | "fdisk"
            | "diskpart"
            | "bcdedit"
            | "shutdown"
            | "reboot"
            | "halt"
            | "poweroff"
    ) || bin.starts_with("mkfs.")
    {
        return CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::Critical,
            reason: format!("system/disk destructive command '{bin}'"),
        };
    }

    // File deletion commands.
    if matches!(
        bin.as_str(),
        "rm" | "del"
            | "erase"
            | "rmdir"
            | "rd"
            | "remove-item"
            | "ri"
            | "clear-content"
            | "shred"
            | "unlink"
    ) {
        let recursive_or_force = args.iter().any(|a| {
            let l = a.to_ascii_lowercase();
            l == "-rf"
                || l == "-fr"
                || l == "-r"
                || l == "-f"
                || l == "--recursive"
                || l == "--force"
                || l == "/s"
                || l == "/q"
                || l == "-recurse"
                || l == "-force"
        });
        return CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: if recursive_or_force {
                BlastRadius::Critical
            } else {
                BlastRadius::High
            },
            reason: format!("destructive deletion command '{bin}'"),
        };
    }

    // Permission, registry, privilege, and process-termination commands.
    if matches!(
        bin.as_str(),
        "chmod"
            | "chown"
            | "chgrp"
            | "icacls"
            | "cacls"
            | "takeown"
            | "set-acl"
            | "reg"
            | "regedit"
            | "taskkill"
            | "kill"
            | "pkill"
            | "killall"
            | "stop-process"
            | "sc"
            | "net"
            | "sudo"
            | "su"
            | "runas"
            | "doas"
    ) {
        return CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::High,
            reason: format!("privileged/system-modifying command '{bin}'"),
        };
    }

    // External network commands.
    if matches!(
        bin.as_str(),
        "curl"
            | "wget"
            | "invoke-webrequest"
            | "iwr"
            | "invoke-restmethod"
            | "irm"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "ssh"
            | "scp"
            | "sftp"
            | "rsync"
            | "ftp"
            | "telnet"
            | "gh"
    ) {
        return CommandClassification {
            risk: RiskClass::External,
            blast_radius: BlastRadius::High,
            reason: format!("external network command '{bin}'"),
        };
    }

    // Git subcommand classification.
    if bin == "git" {
        return classify_git(args);
    }

    // Cargo subcommand classification.
    if bin == "cargo" {
        return classify_cargo(args);
    }

    // `find` is read-only unless `-exec`, `-execdir`, `-ok`, or `-delete` are used.
    if bin == "find" {
        let dangerous = args.iter().any(|a| {
            let l = a.to_ascii_lowercase();
            l == "-exec" || l == "-execdir" || l == "-ok" || l == "-okdir" || l == "-delete"
        });
        if dangerous {
            return CommandClassification {
                risk: RiskClass::Destructive,
                blast_radius: BlastRadius::High,
                reason: "find with -exec/-delete is destructive".to_string(),
            };
        }
        return CommandClassification {
            risk: RiskClass::ReadOnly,
            blast_radius: BlastRadius::Low,
            reason: "read-only find command".to_string(),
        };
    }

    // Safe read-only inspection commands.
    if matches!(
        bin.as_str(),
        "ls" | "dir"
            | "get-childitem"
            | "gci"
            | "cat"
            | "type"
            | "get-content"
            | "gc"
            | "head"
            | "tail"
            | "rg"
            | "ripgrep"
            | "grep"
            | "findstr"
            | "select-string"
            | "wc"
            | "pwd"
            | "get-location"
            | "echo"
            | "printf"
            | "which"
            | "where"
            | "whoami"
            | "hostname"
            | "date"
            | "tree"
            | "stat"
            | "file"
            | "diff"
            | "fc"
            | "sort"
            | "uniq"
            | "jq"
            | "rustc"
    ) {
        return CommandClassification {
            risk: RiskClass::ReadOnly,
            blast_radius: BlastRadius::Low,
            reason: format!("safe read-only command '{bin}'"),
        };
    }

    // Unrecognized command -> fail closed.
    CommandClassification {
        risk: RiskClass::Destructive,
        blast_radius: BlastRadius::High,
        reason: format!("unrecognized command '{bin}' classified as destructive (fail-closed)"),
    }
}

/// Classifies `git <subcommand> ...`.
fn classify_git(args: &[String]) -> CommandClassification {
    // Skip leading global flags like `-C <path>` or `--no-pager`.
    let mut idx = 0;
    while idx < args.len() {
        let a = args[idx].as_str();
        if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" {
            idx += 2;
        } else if a.starts_with('-') {
            idx += 1;
        } else {
            break;
        }
    }

    let Some(subcmd) = args.get(idx).map(|s| s.to_ascii_lowercase()) else {
        return CommandClassification {
            risk: RiskClass::ReadOnly,
            blast_radius: BlastRadius::Low,
            reason: "git without subcommand".to_string(),
        };
    };

    let rest = &args[idx + 1..];

    match subcmd.as_str() {
        "status" | "diff" | "log" | "show" | "rev-parse" | "ls-files" | "blame" | "shortlog"
        | "describe" | "reflog" => CommandClassification {
            risk: RiskClass::ReadOnly,
            blast_radius: BlastRadius::Low,
            reason: format!("read-only git subcommand 'git {subcmd}'"),
        },
        "branch" => {
            let destructive_flag = rest.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-D" | "-d" | "--delete" | "-f" | "--force" | "-M" | "-m" | "--move"
                )
            });
            if destructive_flag {
                CommandClassification {
                    risk: RiskClass::Destructive,
                    blast_radius: BlastRadius::Medium,
                    reason: "git branch deletion/force-move is destructive".to_string(),
                }
            } else {
                CommandClassification {
                    risk: RiskClass::ReadOnly,
                    blast_radius: BlastRadius::Low,
                    reason: "read-only git branch listing".to_string(),
                }
            }
        }
        "push" => {
            let is_force = rest.iter().any(|a| {
                let l = a.to_ascii_lowercase();
                l == "--force"
                    || l == "-f"
                    || l == "--force-with-lease"
                    || l == "--delete"
                    || l.starts_with("--force-with-lease=")
            });
            if is_force {
                CommandClassification {
                    risk: RiskClass::Destructive,
                    blast_radius: BlastRadius::Critical,
                    reason: "git push with force/delete flag is destructive".to_string(),
                }
            } else {
                CommandClassification {
                    risk: RiskClass::External,
                    blast_radius: BlastRadius::High,
                    reason: "git push crosses external remote boundary".to_string(),
                }
            }
        }
        "fetch" | "pull" | "clone" | "ls-remote" => CommandClassification {
            risk: RiskClass::External,
            blast_radius: BlastRadius::Medium,
            reason: format!("git {subcmd} accesses external remote"),
        },
        "reset" => {
            let is_hard = rest.iter().any(|a| a.eq_ignore_ascii_case("--hard"));
            if is_hard {
                CommandClassification {
                    risk: RiskClass::Destructive,
                    blast_radius: BlastRadius::High,
                    reason: "git reset --hard discards uncommitted work".to_string(),
                }
            } else {
                CommandClassification {
                    risk: RiskClass::Write,
                    blast_radius: BlastRadius::Medium,
                    reason: "git reset modifies index/HEAD".to_string(),
                }
            }
        }
        "clean" => CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::High,
            reason: "git clean deletes untracked files".to_string(),
        },
        "rebase" | "filter-branch" => CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::High,
            reason: format!("git {subcmd} rewrites history"),
        },
        "add" | "commit" | "checkout" | "switch" | "stash" | "restore" | "merge" | "init"
        | "cherry-pick" | "tag" => CommandClassification {
            risk: RiskClass::Write,
            blast_radius: BlastRadius::Medium,
            reason: format!("workspace-scoped git write subcommand 'git {subcmd}'"),
        },
        _ => CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::High,
            reason: format!("unrecognized git subcommand 'git {subcmd}' (fail-closed)"),
        },
    }
}

/// Classifies `cargo <subcommand> ...`.
fn classify_cargo(args: &[String]) -> CommandClassification {
    let subcmd = args
        .iter()
        .find(|a| !a.starts_with('-') && !a.starts_with('+'))
        .map(|s| s.to_ascii_lowercase());

    match subcmd.as_deref() {
        None => CommandClassification {
            risk: RiskClass::ReadOnly,
            blast_radius: BlastRadius::Low,
            reason: "cargo version/help invocation".to_string(),
        },
        Some("check" | "clippy" | "metadata" | "tree" | "verify-project" | "locate-project") => {
            CommandClassification {
                risk: RiskClass::ReadOnly,
                blast_radius: BlastRadius::Low,
                reason: format!("read-only cargo check/analysis subcommand 'cargo {}'", subcmd.as_deref().unwrap_or("")),
            }
        }
        Some("test" | "build" | "fmt" | "doc" | "bench" | "run" | "fix" | "update") => {
            CommandClassification {
                risk: RiskClass::Write,
                blast_radius: BlastRadius::Medium,
                reason: format!("workspace build/test cargo subcommand 'cargo {}'", subcmd.as_deref().unwrap_or("")),
            }
        }
        Some("publish" | "install" | "login" | "yank" | "owner") => CommandClassification {
            risk: RiskClass::External,
            blast_radius: BlastRadius::High,
            reason: format!("external registry cargo subcommand 'cargo {}'", subcmd.as_deref().unwrap_or("")),
        },
        Some("clean") => CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::Medium,
            reason: "cargo clean removes build artifacts".to_string(),
        },
        Some(other) => CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::High,
            reason: format!("unrecognized cargo subcommand 'cargo {other}' (fail-closed)"),
        },
    }
}

/// Classifies a shell/script wrapper invoked in shell mode (`is_shell == true`).
fn classify_shell_wrapper(bin: &str, args: &[String]) -> CommandClassification {
    let joined = args.join(" ").to_ascii_lowercase();
    let critical_markers = [
        "rm -rf",
        "rm -fr",
        "remove-item",
        "format ",
        "mkfs",
        "dd if=",
        "git push --force",
        "git push -f",
        "git reset --hard",
        "del /s",
        "rd /s",
    ];
    if critical_markers.iter().any(|m| joined.contains(m)) {
        return CommandClassification {
            risk: RiskClass::Destructive,
            blast_radius: BlastRadius::Critical,
            reason: format!("shell interpreter '{bin}' executing critical destructive command"),
        };
    }

    let external_markers = [
        "curl ",
        "wget ",
        "invoke-webrequest",
        "ssh ",
        "scp ",
        "nc ",
    ];
    if external_markers.iter().any(|m| joined.contains(m)) {
        return CommandClassification {
            risk: RiskClass::External,
            blast_radius: BlastRadius::High,
            reason: format!("shell interpreter '{bin}' invoking external network tool"),
        };
    }

    CommandClassification {
        risk: RiskClass::Destructive,
        blast_radius: BlastRadius::High,
        reason: format!("shell/script interpreter '{bin}' execution requires approval"),
    }
}

/// Returns `true` if the normalized binary stem is a forbidden shell/script interpreter,
/// including versioned binaries such as `python3.12`, `python2.7`, `pythonw`, or `py`.
fn is_shell_interpreter(bin: &str) -> bool {
    if SHELL_INTERPRETERS.contains(&bin) || matches!(bin, "pythonw" | "py") {
        return true;
    }
    for prefix in ["pythonw", "python", "perl", "ruby", "node"] {
        if let Some(rest) = bin.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return true;
            }
        }
    }
    false
}

/// Extracts the normalized lowercase binary stem from `argv[0]`.
fn normalize_binary_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let lower = base.to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1", ".com"] {
        if let Some(stem) = lower.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    lower
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| (*i).to_string()).collect()
    }

    #[test]
    fn empty_argv_is_destructive_critical() {
        let c = classify_argv(&[], false);
        assert_eq!(c.risk, RiskClass::Destructive);
        assert_eq!(c.blast_radius, BlastRadius::Critical);

        let c2 = classify_argv(&s(&["   "]), true);
        assert_eq!(c2.risk, RiskClass::Destructive);
        assert_eq!(c2.blast_radius, BlastRadius::Critical);
    }

    #[test]
    fn restricted_mode_rejects_shell_interpreters_and_metacharacters() {
        for interp in [
            "sh",
            "bash",
            "zsh",
            "cmd",
            "cmd.exe",
            "powershell",
            "pwsh",
            "python",
            "python3",
            r"C:\Windows\System32\cmd.exe",
            "/bin/bash",
        ] {
            let argv = s(&[interp, "-c", "echo hi"]);
            let c = classify_argv(&argv, false);
            assert_eq!(
                c.risk,
                RiskClass::Destructive,
                "expected Destructive for interpreter {interp}"
            );
            assert!(restricted_argv_violation(&argv).is_some());
        }

        for bad_arg in [
            "foo;rm -rf /",
            "a && b",
            "a || b",
            "a | b",
            "`whoami`",
            "$(id)",
            "out > file",
            "in < file",
        ] {
            let argv = s(&["rg", bad_arg]);
            let c = classify_argv(&argv, false);
            assert_eq!(
                c.risk,
                RiskClass::Destructive,
                "expected Destructive for metacharacter arg '{bad_arg}'"
            );
            assert!(restricted_argv_violation(&argv).is_some());
        }
    }

    #[test]
    fn destructive_and_external_commands_classified_accurately() {
        let destructive_cases: &[(&[&str], BlastRadius)] = &[
            (&["rm", "-rf", "/tmp/foo"], BlastRadius::Critical),
            (&["del", "/s", "C:\\temp"], BlastRadius::Critical),
            (&["rmdir", "old"], BlastRadius::High),
            (&["Remove-Item", "-Recurse", "-Force", "dir"], BlastRadius::Critical),
            (&["git", "push", "--force", "origin", "main"], BlastRadius::Critical),
            (&["git", "reset", "--hard", "HEAD~1"], BlastRadius::High),
            (&["format", "D:"], BlastRadius::Critical),
            (&["mkfs.ext4", "/dev/sdb1"], BlastRadius::Critical),
            (&["dd", "if=/dev/zero", "of=/dev/sda"], BlastRadius::Critical),
            (&["chmod", "777", "file"], BlastRadius::High),
            (&["chown", "root:root", "file"], BlastRadius::High),
            (&["icacls", "file", "/grant", "Everyone:F"], BlastRadius::High),
            (&["reg", "delete", "HKCU\\Software\\Test"], BlastRadius::High),
            (&["taskkill", "/F", "/PID", "1234"], BlastRadius::High),
        ];

        for (cmd, expected_blast) in destructive_cases {
            let c = classify_argv(&s(cmd), false);
            assert_eq!(c.risk, RiskClass::Destructive, "cmd={cmd:?}");
            assert_eq!(c.blast_radius, *expected_blast, "cmd={cmd:?}");
        }

        let external_cases: &[&[&str]] = &[
            &["curl", "https://example.com"],
            &["wget", "https://example.com/file"],
            &["Invoke-WebRequest", "https://example.com"],
            &["nc", "10.0.0.1", "4444"],
            &["ssh", "user@host"],
            &["scp", "file", "user@host:/tmp"],
            &["git", "push", "origin", "main"],
        ];

        for cmd in external_cases {
            let c = classify_argv(&s(cmd), false);
            assert_eq!(c.risk, RiskClass::External, "cmd={cmd:?}");
        }
    }

    #[test]
    fn safe_read_only_and_cargo_commands_classified_accurately() {
        let readonly_cases: &[&[&str]] = &[
            &["git", "status"],
            &["git", "diff", "HEAD"],
            &["git", "log", "-n", "5"],
            &["ls", "-la"],
            &["dir"],
            &["cat", "README.md"],
            &["rg", "PolicyEngine", "crates/"],
            &["cargo", "check", "-p", "nirmata-policy"],
        ];

        for cmd in readonly_cases {
            let c = classify_argv(&s(cmd), false);
            assert_eq!(c.risk, RiskClass::ReadOnly, "cmd={cmd:?}");
            assert_eq!(c.blast_radius, BlastRadius::Low, "cmd={cmd:?}");
        }

        let write_cases: &[&[&str]] = &[
            &["cargo", "test", "-p", "nirmata-policy"],
            &["cargo", "build", "--release"],
        ];

        for cmd in write_cases {
            let c = classify_argv(&s(cmd), false);
            assert_eq!(c.risk, RiskClass::Write, "cmd={cmd:?}");
            assert_eq!(c.blast_radius, BlastRadius::Medium, "cmd={cmd:?}");
        }
    }

    #[test]
    fn unknown_command_fails_closed_to_destructive() {
        let c = classify_argv(&s(&["some_unknown_binary", "--flag"]), false);
        assert_eq!(c.risk, RiskClass::Destructive);
        assert_eq!(c.blast_radius, BlastRadius::High);
    }
}
