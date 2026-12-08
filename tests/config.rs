use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let mut id = [0; 16];
        openssl::rand::rand_bytes(&mut id).unwrap();
        let dir =
            std::env::temp_dir().join(format!("mtcap-config-{:032x}", u128::from_be_bytes(id)));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn cli(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mtcap"));
        cmd.env("HOME", &self.0)
            .env("PATH", &self.0)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn config(&self) -> PathBuf {
        self.0.join(".config/mtcap/config.toml")
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn concurrent_add_and_first_load_preserve_all_devices() {
    let home = Home::new();
    let mut adds = Vec::new();
    let mut readers = Vec::new();
    for i in 0..20 {
        readers.push(home.cli(&["devices", "--json"]).spawn().unwrap());
        adds.push(
            home.cli(&["add", &format!("router-{i}"), "router.test", "user"])
                .spawn()
                .unwrap(),
        );
    }
    for child in adds {
        success(child.wait_with_output().unwrap());
    }
    for child in readers {
        let output = child.wait_with_output().unwrap();
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
        success(output);
    }
    let children: Vec<_> = (0..8)
        .map(|_| {
            home.cli(&["add", "Лаб 1.2", "lab.test", "user"])
                .spawn()
                .unwrap()
        })
        .collect();
    let mut added = 0;
    for child in children {
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            added += 1;
        } else {
            assert!(String::from_utf8_lossy(&output.stderr).contains("already exists"));
        }
    }
    assert_eq!(added, 1);
    let path = home.config();
    let data = fs::read_to_string(&path).unwrap();
    let config: toml::Value = toml::from_str(&data).unwrap();
    assert_eq!(config["device"].as_array().unwrap().len(), 21);
    assert!(data.starts_with("# mtcap:"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn symlink_comments_and_invalid_config_are_preserved() {
    let home = Home::new();
    let config = home.config();
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let target = home.0.join("managed.toml");
    symlink(&target, &config).unwrap();
    assert!(!home.cli(&["devices"]).status().unwrap().success());
    let original = "# manual setting\n[hosts]\n\"192.0.2.1\" = \"printer\"\n";
    fs::write(&target, original).unwrap();
    success(
        home.cli(&["add", "router", "lab.test", "user"])
            .output()
            .unwrap(),
    );
    assert!(config.is_symlink());
    assert!(fs::read_to_string(&target).unwrap().starts_with(original));
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::write(&target, "[broken").unwrap();
    assert!(!home
        .cli(&["add", "second", "lab.test", "user"])
        .status()
        .unwrap()
        .success());
    assert_eq!(fs::read_to_string(target).unwrap(), "[broken");
}

#[test]
fn all_user_supplied_names_are_checked() {
    let home = Home::new();
    for name in ["", ".", "..", "group/router", "router\\lab", "line\nbreak"] {
        for args in [vec!["add", name, "lab.test", "user"], vec!["forget", name]] {
            let out = home.cli(&args).output().unwrap();
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("invalid device name"));
        }
    }
    assert!(!home.config().exists());
    fs::create_dir_all(home.config().parent().unwrap()).unwrap();
    fs::write(
        home.config(),
        "[[device]]\nname='group/router'\nhost='lab.test'\nuser='x'\n",
    )
    .unwrap();
    let out = home.cli(&["devices"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid device name"));
}
