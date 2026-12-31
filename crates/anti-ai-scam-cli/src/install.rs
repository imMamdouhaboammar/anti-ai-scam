use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub fn install_claude_hook(binary_path: &str, settings_path: Option<PathBuf>) -> Result<PathBuf, String> {
    let path = settings_path.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".claude/settings.json")
    });

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create dir: {e}"))?;
    }

    let mut root: Value = if path.exists() {
        let content = fs::read_to_string(&path).map_err(|e| format!("read error: {e}"))?;
        serde_json::from_str(&content).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    let hook_cmd = format!("{binary_path} hook claude");
    let entry = json!({
        "matcher": "Bash|Read|Write|Edit|WebFetch",
        "hooks": [
            {
                "type": "command",
                "command": hook_cmd
            }
        ]
    });

    let hooks = root
        .as_object_mut()
        .ok_or("settings.json root is not an object")?
        .entry("hooks")
        .or_insert_with(|| json!({}));

    let pre_tool = hooks
        .as_object_mut()
        .ok_or("hooks field is not an object")?
        .entry("PreToolUse")
        .or_insert_with(|| json!([]));

    let arr = pre_tool
        .as_array_mut()
        .ok_or("PreToolUse field is not an array")?;

    let already_present = arr.iter().any(|item| item.to_string().contains("anti-ai-scam"));
    if !already_present {
        arr.push(entry);
    }

    let pretty = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?;
    fs::write(&path, pretty).map_err(|e| format!("write error: {e}"))?;
    Ok(path)
}

pub fn generate_launch_agent_plist(daemon_bin: &Path) -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.anti-ai-scam.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>{}/.anti-ai-scam/daemon.err.log</string>
</dict>
</plist>
"#,
        daemon_bin.display(),
        home
    )
}

pub fn zsh_hook_snippet(binary_path: &str) -> String {
    format!(
        r#"# Anti-AI Scam zsh preexec guard
anti_ai_scam_preexec() {{
    local cmd="$1"
    {binary_path} hook zsh --command "$cmd" || return 1
}}
autoload -Uz add-zsh-hook
add-zsh-hook preexec anti_ai_scam_preexec
"#
    )
}
