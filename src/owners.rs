//! Who may change PHP's settings files. A site that can write to php.ini, the scan folder or a
//! pool file can turn every protection off, and in a pool file choose to run as another user.
//! Only asked on Linux and macOS, from the files' owners and modes.

use crate::checks::{Finding, Severity};
use crate::fs::Fs;
use std::collections::{BTreeMap, BTreeSet};

/// Names the web server or PHP runs as in packaged setups.
const WEB_USERS: [&str; 6] = ["www-data", "apache", "nginx", "http", "wwwrun", "nobody"];

/// The accounts scripts run as, with every group each is in.
#[derive(Debug, Default)]
pub struct WebUsers(BTreeMap<u32, (String, BTreeSet<u32>)>);

impl WebUsers {
    /// `pools` are the users PHP-FPM's pools name. Accounts come from the audited system's own
    /// /etc/passwd and /etc/group.
    pub fn read(fs: &Fs, pools: &[String]) -> WebUsers {
        WebUsers::parse(
            &fs.read("/etc/passwd").unwrap_or_default(),
            &fs.read("/etc/group").unwrap_or_default(),
            pools,
        )
    }

    fn parse(passwd: &str, group: &str, pools: &[String]) -> WebUsers {
        let mut out = BTreeMap::new();
        for l in passwd.lines() {
            let f: Vec<&str> = l.split(':').collect();
            let (Some(name), Some(uid), Some(gid)) = (
                f.first(),
                f.get(2).and_then(|n| n.parse::<u32>().ok()),
                f.get(3).and_then(|n| n.parse::<u32>().ok()),
            ) else {
                continue;
            };
            if uid == 0
                || !(WEB_USERS.contains(name) || pools.iter().any(|p| p == name || *p == f[2]))
            {
                continue;
            }
            let mut groups = BTreeSet::from([gid]);
            for g in group.lines() {
                let g: Vec<&str> = g.split(':').collect();
                if let (Some(id), Some(members)) = (g.get(2).and_then(|n| n.parse().ok()), g.get(3))
                    && members.split(',').any(|m| m.trim() == *name)
                {
                    groups.insert(id);
                }
            }
            out.insert(uid, (name.to_string(), groups));
        }
        WebUsers(out)
    }

    /// Why scripts can write to something with this owner, group and mode.
    fn writer(&self, uid: u32, gid: u32, mode: u32) -> Option<String> {
        if mode & 0o002 != 0 {
            return Some("every user on the server".into());
        }
        if let Some((name, _)) = self.0.get(&uid) {
            // The owner can always give the write permission back.
            return Some(format!("{name}, who owns it"));
        }
        self.0
            .values()
            .find(|(_, groups)| mode & 0o020 != 0 && groups.contains(&gid))
            .map(|(name, _)| format!("{name}, through its group"))
    }
}

/// A finding for each settings file, or folder of them, that scripts could change.
pub fn check(fs: &Fs, files: &[String], users: &WebUsers) -> Vec<Finding> {
    let mut paths: BTreeSet<String> = files.iter().cloned().collect();
    paths.extend(files.iter().map(|f| fs.parent(f)));
    paths
        .iter()
        .filter_map(|p| {
            let (uid, gid, mode) = fs.owner(p)?;
            let who = users.writer(uid, gid, mode)?;
            // A folder with the sticky bit, such as /tmp, protects the files of others in it.
            let folder = fs.is_dir(p);
            Some(Finding {
                id: "files.writable".into(),
                severity: Severity::High,
                title: "PHP's settings can be changed by a web script's user".into(),
                why: format!(
                    "{p} can be changed by {who}. A hacked site can then turn off every protection{}.",
                    if folder { ", by adding or replacing files in it" } else { "" }
                ),
                fix: format!(
                    "sudo chown root:root '{p}' && sudo chmod {} '{p}'",
                    if folder { "755" } else { "644" }
                ),
                setting: Some("owner and mode".into()),
                value: Some(format!("uid {uid}, gid {gid}, {:04o}", mode & 0o7777)),
                source: Some(p.clone()),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_can_write() {
        let users = WebUsers::parse(
            "root:x:0:0::/root:/bin/sh\nwww-data:x:33:33::/var/www:/bin/false\nshop:x:1001:1001::/srv/shop:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\nbroken\n",
            "deploy:x:50:ann,shop\nwww-data:x:33:\n",
            &["shop".to_string(), "root".to_string()],
        );
        assert_eq!(users.writer(0, 0, 0o644), None);
        assert_eq!(
            users.writer(1000, 1000, 0o664),
            None,
            "an administrator's own file"
        );
        assert_eq!(
            users.writer(0, 0, 0o666).unwrap(),
            "every user on the server"
        );
        assert_eq!(users.writer(33, 0, 0o444).unwrap(), "www-data, who owns it");
        assert_eq!(
            users.writer(0, 50, 0o664).unwrap(),
            "shop, through its group"
        );
        assert_eq!(users.writer(0, 50, 0o644), None);
    }
}
