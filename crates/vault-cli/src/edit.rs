//! `vault edit`: parsing of the flags and one atomic application to an item.
//!
//! Values given on the command line are a dev-tool convenience and are visible in process
//! listings; secrets should come through `--set-env`.

use anyhow::{Result, anyhow, bail};
use vault_core::{Field, FieldKind, Item, ItemIcon, SecretString, UnlockedVault, Uuid};

use crate::sanitize_line;

/// How `--set` names its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldRef {
    Id(Uuid),
    Name(String),
}

pub struct NewField {
    pub kind: FieldKind,
    pub name: String,
    pub value: SecretString,
}

#[derive(Default)]
pub struct EditPlan {
    pub title: Option<String>,
    pub favorite: Option<bool>,
    pub tags_add: Vec<String>,
    pub tags_rm: Vec<String>,
    /// `Some(None)` is `--icon auto`.
    pub icon: Option<Option<ItemIcon>>,
    pub sets: Vec<(FieldRef, SecretString)>,
    /// `--set-env` sets: like `sets`, but a name that does not exist yet (and is not declared by
    /// an `--add`) is created as a masked password field, never as visible text.
    pub secret_sets: Vec<(FieldRef, SecretString)>,
    pub adds: Vec<NewField>,
    pub rm_fields: Vec<Uuid>,
}

impl EditPlan {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.favorite.is_none()
            && self.tags_add.is_empty()
            && self.tags_rm.is_empty()
            && self.icon.is_none()
            && self.sets.is_empty()
            && self.secret_sets.is_empty()
            && self.adds.is_empty()
            && self.rm_fields.is_empty()
    }
}

fn valid_color(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// `auto` | `symbol:<IconName>[:#RRGGBB]` | `letter:#RRGGBB`.
pub fn parse_icon(s: &str) -> Result<Option<ItemIcon>> {
    if s == "auto" {
        return Ok(None);
    }
    let parts: Vec<&str> = s.split(':').collect();
    match parts.as_slice() {
        ["symbol", name] | ["symbol", name, _] if !name.is_empty() => {
            let mut icon = ItemIcon::new("symbol", *name);
            if let [_, _, c] = parts.as_slice() {
                if !valid_color(c) {
                    bail!("icon colour must be #RRGGBB");
                }
                icon.color = Some((*c).to_owned());
            }
            Ok(Some(icon))
        }
        ["letter", c] if valid_color(c) => {
            let mut icon = ItemIcon::new("letter", "");
            icon.color = Some((*c).to_owned());
            Ok(Some(icon))
        }
        _ => bail!("icon must be auto, symbol:<IconName>[:#RRGGBB] or letter:#RRGGBB"),
    }
}

/// `<field>=<value>` where `<field>` is an id UUID or a name.
pub fn parse_target(s: &str) -> Result<(FieldRef, String)> {
    let (key, value) = s
        .split_once('=')
        .ok_or_else(|| anyhow!("expected <field>=<value>"))?;
    Ok((parse_field_ref(key)?, value.to_owned()))
}

pub fn parse_field_ref(key: &str) -> Result<FieldRef> {
    if key.is_empty() {
        bail!("field name or id must not be empty");
    }
    Ok(match key.parse::<Uuid>() {
        Ok(id) => FieldRef::Id(id),
        Err(_) => FieldRef::Name(key.to_owned()),
    })
}

/// `<kind>:<name>[=<value>]`; kinds text, password, url, notes, email, section.
pub fn parse_add(s: &str) -> Result<NewField> {
    let (kind, rest) = s
        .split_once(':')
        .ok_or_else(|| anyhow!("expected <kind>:<name>[=<value>]"))?;
    let kind = match kind {
        "text" => FieldKind::Text,
        "password" => FieldKind::Password,
        "url" => FieldKind::Url,
        "notes" => FieldKind::Notes,
        "email" => FieldKind::Email,
        "section" => FieldKind::Section,
        other => bail!(
            "unknown field kind \"{}\" (text, password, url, notes, email, section)",
            sanitize_line(other)
        ),
    };
    let (name, value) = rest.split_once('=').unwrap_or((rest, ""));
    let value = if kind == FieldKind::Section {
        String::new()
    } else {
        value.to_owned()
    };
    Ok(NewField {
        kind,
        name: name.to_owned(),
        value: SecretString::new(value),
    })
}

fn name_matches<'a>(item: &'a Item, name: &'a str) -> impl Iterator<Item = &'a Field> {
    item.fields
        .iter()
        .filter(move |f| f.kind != FieldKind::Section && f.name.eq_ignore_ascii_case(name))
}

/// Adds that declare `name` (sections take no value and never match).
fn added_matches<'a>(plan: &'a EditPlan, name: &'a str) -> impl Iterator<Item = &'a NewField> {
    plan.adds
        .iter()
        .filter(move |a| a.kind != FieldKind::Section && a.name.eq_ignore_ascii_case(name))
}

fn ambiguous(name: &str, n: usize) -> anyhow::Error {
    anyhow!(
        "ambiguous: {n} fields named \"{}\"; use the field id instead (`vault get --ids`): --set <id>=<value>",
        sanitize_line(name)
    )
}

/// Check the whole plan against the item without changing anything.
/// Refuse a tag longer than [`vault_core::item::MAX_TAG_LEN`] bytes; the message names no tag text.
pub fn check_tags(tags: &[String]) -> Result<()> {
    if tags.iter().all(|t| vault_core::item::tag_fits(t)) {
        Ok(())
    } else {
        bail!("tag is longer than {} bytes", vault_core::item::MAX_TAG_LEN)
    }
}

fn validate(item: &Item, plan: &EditPlan) -> Result<()> {
    check_tags(&plan.tags_add)?;
    let mut created: Vec<&str> = Vec::new();
    for (target, _) in plan.sets.iter().chain(&plan.secret_sets) {
        match target {
            FieldRef::Id(id) => {
                let f = item
                    .fields
                    .iter()
                    .find(|f| f.id == *id)
                    .ok_or_else(|| anyhow!("no field with id {id}"))?;
                if f.kind == FieldKind::Section {
                    bail!("field {id} is a section heading and takes no value");
                }
            }
            FieldRef::Name(name) => {
                let n = name_matches(item, name).count()
                    + created
                        .iter()
                        .filter(|c| c.eq_ignore_ascii_case(name))
                        .count();
                if n > 1 {
                    return Err(ambiguous(name, n));
                }
                if n == 0 {
                    // Not on the item: it fills a same-command `--add`, which must be unique.
                    let declared = added_matches(plan, name).count();
                    if declared > 1 {
                        return Err(ambiguous(name, declared));
                    }
                    created.push(name);
                }
            }
        }
    }
    // One field given a value by both `--set` and `--set-env`: which one wins would depend on
    // internal order, and a plain value could expose what the env value meant to hide.
    let key = |t: &FieldRef| match t {
        FieldRef::Id(id) => (Some(*id), String::new()),
        FieldRef::Name(n) => match name_matches(item, n).next() {
            Some(f) => (Some(f.id), String::new()),
            None => (None, n.to_ascii_lowercase()),
        },
    };
    for (t, _) in &plan.sets {
        let k = key(t);
        if plan.secret_sets.iter().any(|(u, _)| key(u) == k) {
            let label = match t {
                FieldRef::Id(id) => id.to_string(),
                FieldRef::Name(n) => sanitize_line(n),
            };
            bail!("conflicting --set and --set-env for field \"{label}\"; give the value once");
        }
    }
    for id in &plan.rm_fields {
        if !item.fields.iter().any(|f| f.id == *id) {
            bail!("no field with id {id}");
        }
    }
    Ok(())
}

/// One line per field that `--set-env` fills although its kind is not sensitive (an existing
/// text field, or a same-command `--add` of such a kind): `get` will show the value. Fields
/// created by `--set-env` are passwords and never warn. Computed before the edit.
pub fn visible_secret_warnings(item: &Item, plan: &EditPlan) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for (target, _) in &plan.secret_sets {
        let (name, kind) = match target {
            FieldRef::Id(id) => match item.fields.iter().find(|f| f.id == *id) {
                Some(f) => (f.name.as_str(), f.kind),
                None => continue,
            },
            FieldRef::Name(n) => match name_matches(item, n).next() {
                Some(f) => (f.name.as_str(), f.kind),
                None => match added_matches(plan, n).next() {
                    Some(a) => (a.name.as_str(), a.kind),
                    None => continue,
                },
            },
        };
        if kind.is_sensitive() || kind == FieldKind::Section {
            continue;
        }
        let key = name.to_ascii_lowercase();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(format!(
            "warning: field \"{}\" is not a password field; its value will be shown",
            sanitize_line(name)
        ));
    }
    out
}

/// Apply `plan` to `item` inside one edit: validated first so a failure changes nothing.
pub fn apply(v: &mut UnlockedVault, item_id: Uuid, plan: &EditPlan, now: u64) -> Result<()> {
    let item = v
        .get(item_id)
        .filter(|i| !i.is_deleted())
        .ok_or_else(|| anyhow!("no such item"))?;
    validate(item, plan)?;
    // Values aimed at a name that a same-command `--add` declares fill that add.
    let mut adds: Vec<(FieldKind, String, SecretString)> = plan
        .adds
        .iter()
        .map(|a| (a.kind, a.name.clone(), a.value.clone()))
        .collect();
    let sets = plan
        .sets
        .iter()
        .map(|(t, v)| (t, v, FieldKind::Text))
        .chain(
            plan.secret_sets
                .iter()
                .map(|(t, v)| (t, v, FieldKind::Password)),
        );
    for (target, value, new_kind) in sets {
        let value = value.clone();
        let item = v.get(item_id).ok_or_else(|| anyhow!("item vanished"))?;
        match target {
            FieldRef::Id(id) => v.set_field(item_id, *id, value, now)?,
            FieldRef::Name(name) => {
                if name_matches(item, name).next().is_some() {
                    v.set_field_named(item_id, name, value, now)?;
                } else if let Some(a) = adds
                    .iter_mut()
                    .find(|a| a.0 != FieldKind::Section && a.1.eq_ignore_ascii_case(name))
                {
                    a.2 = value;
                } else {
                    let f = Field::new(name.clone(), new_kind, value, now);
                    v.update(item_id, now, |it| it.fields.push(f))?;
                }
            }
        }
    }
    let meta = plan.title.is_some()
        || plan.favorite.is_some()
        || !plan.tags_add.is_empty()
        || !plan.tags_rm.is_empty()
        || plan.icon.is_some()
        || !plan.adds.is_empty();
    if meta {
        v.update(item_id, now, |it| {
            if let Some(t) = &plan.title {
                it.title.clone_from(t);
            }
            if let Some(f) = plan.favorite {
                it.favorite = f;
            }
            for t in &plan.tags_rm {
                it.tags.retain(|x| !x.eq_ignore_ascii_case(t));
            }
            for t in &plan.tags_add {
                if !it.tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    it.tags.push(t.clone());
                }
            }
            if let Some(icon) = &plan.icon {
                it.icon.clone_from(icon);
            }
            for (kind, name, value) in &adds {
                it.fields
                    .push(Field::new(name.clone(), *kind, value.clone(), now));
            }
        })?;
    }
    for id in &plan.rm_fields {
        v.remove_field(item_id, *id, now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{ExposeSecret, KdfParams};

    fn vault_with(fields: &[(&str, FieldKind)]) -> (UnlockedVault, Uuid) {
        let mut v = UnlockedVault::create(
            &SecretString::new("pw".to_owned()),
            KdfParams::for_tests(),
            Uuid::nil(),
        );
        let mut i = Item::new("t", Uuid::nil(), 1);
        for (n, k) in fields {
            i.fields
                .push(Field::new(*n, *k, SecretString::new("old".to_owned()), 1));
        }
        let id = v.insert(i, 1);
        (v, id)
    }

    #[test]
    fn tags_over_the_limit_are_refused_without_naming_them() {
        let ok = "t".repeat(256);
        assert!(check_tags(&[ok.clone(), "x".into()]).is_ok());
        let long = "SECRETTAG".repeat(30);
        let e = check_tags(&[ok, long.clone()]).unwrap_err().to_string();
        assert_eq!(e, "tag is longer than 256 bytes");
        assert!(!e.contains("SECRETTAG"));
        // Through `apply`: nothing changes.
        let (mut v, id) = vault_with(&[]);
        let plan = EditPlan {
            title: Some("renamed".into()),
            tags_add: vec![long],
            ..Default::default()
        };
        assert!(apply(&mut v, id, &plan, 2).is_err());
        assert_eq!(v.get(id).unwrap().title, "t");
    }

    #[test]
    fn icon_forms() {
        assert_eq!(parse_icon("auto").unwrap(), None);
        let s = parse_icon("symbol:key:#A1b2C3").unwrap().unwrap();
        assert_eq!((s.kind.as_str(), s.value.as_str()), ("symbol", "key"));
        assert_eq!(s.color.as_deref(), Some("#A1b2C3"));
        let l = parse_icon("letter:#000000").unwrap().unwrap();
        assert_eq!((l.kind.as_str(), l.value.as_str()), ("letter", ""));
        for bad in [
            "",
            "symbol",
            "symbol:",
            "symbol:k:red",
            "letter",
            "letter:red",
            "logo:x",
        ] {
            assert!(parse_icon(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn add_parsing() {
        let a = parse_add("section:Work=ignored").unwrap();
        assert_eq!(a.kind, FieldKind::Section);
        assert_eq!(a.value.expose_secret(), "");
        let a = parse_add("password:pin").unwrap();
        assert_eq!((a.kind, a.name.as_str()), (FieldKind::Password, "pin"));
        let a = parse_add("url:site=https://x?a=b").unwrap();
        assert_eq!(a.value.expose_secret(), "https://x?a=b");
        assert!(parse_add("totp:x").is_err());
        assert!(parse_add("nokind").is_err());
    }

    #[test]
    fn set_by_name_id_and_new_name() {
        let (mut v, id) = vault_with(&[("user", FieldKind::Text)]);
        let fid = v.get(id).unwrap().fields[0].id;
        let plan = EditPlan {
            sets: vec![
                (FieldRef::Name("USER".into()), SecretString::new("a".into())),
                (
                    FieldRef::Name("fresh".into()),
                    SecretString::new("b".into()),
                ),
            ],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 10).unwrap();
        let it = v.get(id).unwrap();
        assert_eq!(it.fields[0].value.expose_secret(), "a");
        assert_eq!(it.fields[1].name, "fresh");
        assert_eq!(it.fields[1].kind, FieldKind::Text);
        let plan = EditPlan {
            sets: vec![(FieldRef::Id(fid), SecretString::new("c".into()))],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 20).unwrap();
        assert_eq!(v.get(id).unwrap().fields[0].value.expose_secret(), "c");
    }

    fn sv(s: &str) -> SecretString {
        SecretString::new(s.to_owned())
    }

    fn named<'a>(v: &'a UnlockedVault, id: Uuid, n: &str) -> Vec<&'a Field> {
        v.get(id)
            .unwrap()
            .fields
            .iter()
            .filter(|f| f.name == n)
            .collect()
    }

    #[test]
    fn set_env_on_missing_name_creates_password_field() {
        let (mut v, id) = vault_with(&[]);
        let plan = EditPlan {
            secret_sets: vec![(FieldRef::Name("tok".into()), sv("s3cret"))],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 10).unwrap();
        let f = named(&v, id, "tok");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, FieldKind::Password);
        assert_eq!(f[0].value.expose_secret(), "s3cret");
    }

    #[test]
    fn set_fills_a_same_command_add_with_one_field() {
        let (mut v, id) = vault_with(&[]);
        let plan = EditPlan {
            adds: vec![
                parse_add("password:pw").unwrap(),
                parse_add("text:u").unwrap(),
            ],
            secret_sets: vec![(FieldRef::Name("PW".into()), sv("x"))],
            sets: vec![(FieldRef::Name("u".into()), sv("y"))],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 10).unwrap();
        let f = named(&v, id, "pw");
        assert_eq!((f.len(), f[0].kind), (1, FieldKind::Password));
        assert_eq!(f[0].value.expose_secret(), "x");
        let f = named(&v, id, "u");
        assert_eq!((f.len(), f[0].kind), (1, FieldKind::Text));
        assert_eq!(f[0].value.expose_secret(), "y");
        assert_eq!(v.get(id).unwrap().fields.len(), 2);
    }

    #[test]
    fn set_env_on_existing_field_keeps_kind_and_plain_set_creates_text() {
        let (mut v, id) = vault_with(&[("note", FieldKind::Text)]);
        let plan = EditPlan {
            secret_sets: vec![(FieldRef::Name("note".into()), sv("n"))],
            sets: vec![(FieldRef::Name("new".into()), sv("m"))],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 10).unwrap();
        assert_eq!(named(&v, id, "note")[0].kind, FieldKind::Text);
        assert_eq!(named(&v, id, "note")[0].value.expose_secret(), "n");
        assert_eq!(named(&v, id, "new")[0].kind, FieldKind::Text);
    }

    #[test]
    fn set_and_set_env_on_one_field_are_refused() {
        let (mut v, id) = vault_with(&[("have", FieldKind::Text)]);
        let have_id = v.get(id).unwrap().fields[0].id;
        let cases = [
            (
                "new",
                vec![],
                FieldRef::Name("new".into()),
                FieldRef::Name("NEW".into()),
            ),
            (
                "pw",
                vec![parse_add("password:pw").unwrap()],
                FieldRef::Name("pw".into()),
                FieldRef::Name("pw".into()),
            ),
            (
                "have",
                vec![],
                FieldRef::Name("have".into()),
                FieldRef::Name("HAVE".into()),
            ),
            (
                "have",
                vec![],
                FieldRef::Id(have_id),
                FieldRef::Name("have".into()),
            ),
        ];
        for (name, adds, plain, secret) in cases {
            let plan = EditPlan {
                title: Some("changed".into()),
                sets: vec![(plain, sv("plainA"))],
                secret_sets: vec![(secret, sv("TOPSECRET"))],
                adds,
                ..Default::default()
            };
            let e = format!("{:#}", apply(&mut v, id, &plan, 10).unwrap_err());
            assert!(
                e.contains("conflicting --set and --set-env for field")
                    && e.contains("give the value once"),
                "{name}: {e}"
            );
            assert!(!e.contains("TOPSECRET") && !e.contains("plainA"), "{e}");
            let it = v.get(id).unwrap();
            assert_eq!((it.title.as_str(), it.fields.len()), ("t", 1), "{name}");
            assert_eq!(it.fields[0].value.expose_secret(), "old");
        }
        // Different fields, and repeats of one flag, are fine.
        let plan = EditPlan {
            sets: vec![(FieldRef::Name("a".into()), sv("1"))],
            secret_sets: vec![
                (FieldRef::Name("b".into()), sv("2")),
                (FieldRef::Name("b".into()), sv("3")),
            ],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 20).unwrap();
        assert_eq!(named(&v, id, "b")[0].value.expose_secret(), "3");
    }

    #[test]
    fn visible_secret_warnings_cover_only_non_sensitive_targets() {
        let (v, id) = vault_with(&[("plain", FieldKind::Text), ("pw", FieldKind::Password)]);
        let item = v.get(id).unwrap();
        let w = |adds: &[&str], sets: &[&str], envs: &[&str]| {
            let plan = EditPlan {
                adds: adds.iter().map(|a| parse_add(a).unwrap()).collect(),
                sets: sets
                    .iter()
                    .map(|n| (FieldRef::Name((*n).into()), sv("x")))
                    .collect(),
                secret_sets: envs
                    .iter()
                    .map(|n| (FieldRef::Name((*n).into()), sv("x")))
                    .collect(),
                ..Default::default()
            };
            visible_secret_warnings(item, &plan)
        };
        let line = |n: &str| {
            format!("warning: field \"{n}\" is not a password field; its value will be shown")
        };
        assert_eq!(w(&["text:u"], &[], &["u", "U"]), [line("u")]);
        assert_eq!(w(&[], &[], &["PLAIN"]), [line("plain")]);
        assert!(w(&["password:p"], &[], &["p"]).is_empty());
        assert!(w(&[], &[], &["pw"]).is_empty());
        assert!(w(&[], &[], &["brand-new"]).is_empty());
        assert!(w(&["text:u"], &["u"], &[]).is_empty());
        assert!(w(&[], &["plain"], &[]).is_empty());
        assert_eq!(w(&["text:a\nb"], &[], &["a\nb"]), [line("a\\nb")]);
    }

    #[test]
    fn set_aimed_at_two_adds_is_ambiguous_and_changes_nothing() {
        let (mut v, id) = vault_with(&[]);
        let plan = EditPlan {
            adds: vec![
                parse_add("text:d").unwrap(),
                parse_add("password:D").unwrap(),
            ],
            secret_sets: vec![(FieldRef::Name("d".into()), sv("TOPSECRET"))],
            ..Default::default()
        };
        let e = format!("{:#}", apply(&mut v, id, &plan, 10).unwrap_err());
        assert!(e.contains("ambiguous: 2 fields named \"d\""), "{e}");
        assert!(!e.contains("TOPSECRET"));
        assert!(v.get(id).unwrap().fields.is_empty());
    }

    #[test]
    fn ambiguity_changes_nothing_and_id_works() {
        let (mut v, id) = vault_with(&[("dup", FieldKind::Text), ("dup", FieldKind::Text)]);
        let plan = EditPlan {
            title: Some("new".into()),
            sets: vec![(FieldRef::Name("dup".into()), SecretString::new("x".into()))],
            ..Default::default()
        };
        let e = apply(&mut v, id, &plan, 10).unwrap_err().to_string();
        assert!(
            e.contains("ambiguous: 2 fields named \"dup\"") && e.contains("id"),
            "{e}"
        );
        assert_eq!(v.get(id).unwrap().title, "t");
        let second = v.get(id).unwrap().fields[1].id;
        let plan = EditPlan {
            sets: vec![(FieldRef::Id(second), SecretString::new("x".into()))],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 20).unwrap();
        let it = v.get(id).unwrap();
        assert_eq!(it.fields[0].value.expose_secret(), "old");
        assert_eq!(it.fields[1].value.expose_secret(), "x");
    }

    #[test]
    fn meta_add_and_remove() {
        let (mut v, id) = vault_with(&[("gone", FieldKind::Text)]);
        v.update(id, 2, |it| it.tags.push("b".into())).unwrap();
        let gone = v.get(id).unwrap().fields[0].id;
        let plan = EditPlan {
            title: Some("Renamed".into()),
            favorite: Some(true),
            tags_add: vec!["a".into(), "A".into()],
            tags_rm: vec!["b".into()],
            icon: Some(parse_icon("letter:#112233").unwrap()),
            adds: vec![parse_add("section:Head").unwrap()],
            rm_fields: vec![gone],
            ..Default::default()
        };
        apply(&mut v, id, &plan, 10).unwrap();
        let it = v.get(id).unwrap();
        assert_eq!(it.title, "Renamed");
        assert!(it.favorite);
        assert_eq!(it.tags, ["a"]);
        assert!(it.icon.is_some());
        assert_eq!(it.fields.len(), 1);
        assert_eq!(it.fields[0].kind, FieldKind::Section);
        assert_eq!(it.fields[0].value.expose_secret(), "");
        assert!(it.removed_fields.iter().any(|t| t.id == gone));
        let plan = EditPlan {
            icon: Some(None),
            ..Default::default()
        };
        apply(&mut v, id, &plan, 20).unwrap();
        assert!(v.get(id).unwrap().icon.is_none());
        let plan = EditPlan {
            rm_fields: vec![gone],
            ..Default::default()
        };
        assert!(apply(&mut v, id, &plan, 30).is_err());
    }

    #[test]
    fn set_on_a_section_is_refused() {
        let (mut v, id) = vault_with(&[("Head", FieldKind::Section)]);
        let sid = v.get(id).unwrap().fields[0].id;
        let plan = EditPlan {
            sets: vec![(FieldRef::Id(sid), SecretString::new("x".into()))],
            ..Default::default()
        };
        let e = apply(&mut v, id, &plan, 10).unwrap_err().to_string();
        assert!(e.contains("is a section heading and takes no value"), "{e}");
        assert_eq!(v.get(id).unwrap().fields[0].value.expose_secret(), "old");
    }
}
