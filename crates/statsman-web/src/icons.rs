//! The icons in `ui/icons`, put into the page once so `<use href="#i-name">`
//! works everywhere. To add one: save the file there and list it here.

use std::sync::LazyLock;

macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../ui/icons/", $name, ".svg")))),*]
    };
}

const ICONS: &[(&str, &str)] = icons![
    "add",
    "ban",
    "clock",
    "close",
    "database",
    "delete",
    "details",
    "down",
    "edit",
    "history",
    "key",
    "kick",
    "listeners",
    "lock",
    "log",
    "logout",
    "mount",
    "open",
    "overview",
    "page",
    "pause",
    "phone",
    "play",
    "reserve",
    "restart",
    "save",
    "search",
    "send",
    "server-dnas",
    "server-icecast2",
    "server-shoutcast2",
    "server-steamcast",
    "servers",
    "settings",
    "song",
    "staff",
    "stop",
    "table",
    "tower",
    "up",
    "upload",
    "user",
    "video",
    "web",
];

/// The page with all icons filled in.
pub static PAGE: LazyLock<String> = LazyLock::new(|| {
    let symbols: String = ICONS
        .iter()
        .map(|(name, svg)| {
            svg.trim()
                .replacen(
                    "<svg xmlns=\"http://www.w3.org/2000/svg\"",
                    &format!("<symbol id=\"i-{name}\""),
                    1,
                )
                .replace("</svg>", "</symbol>\n")
        })
        .collect();
    include_str!("../ui/index.html").replace("<!-- icons -->", &symbols)
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_listed_and_every_used_one_exists() {
        let listed: Vec<&str> = ICONS.iter().map(|(name, _)| *name).collect();
        for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/ui/icons")).unwrap() {
            let file = file.unwrap().file_name().into_string().unwrap();
            assert!(listed.contains(&file.trim_end_matches(".svg")), "{file} is not listed");
        }
        assert_eq!(PAGE.matches("<symbol id=").count(), ICONS.len());
        assert!(!PAGE.contains("<!-- icons -->"));
        for part in PAGE.split("href=\"#i-").skip(1) {
            let name = part.split('"').next().unwrap();
            assert!(listed.contains(&name), "no icon called {name}");
        }
        // In the script, icons are always named as icon('name') or icon: 'name'.
        let script = include_str!("../ui/app.js");
        for start in ["icon('", "icon: '", "? 'pause' : '", "? 'stop' : '", "? 'video' : '"] {
            for part in script.split(start).skip(1) {
                let name = part.split('\'').next().unwrap();
                assert!(listed.contains(&name) || name.ends_with('-'), "no icon called {name}");
            }
        }
    }
}
