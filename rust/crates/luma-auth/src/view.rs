use std::collections::BTreeMap;

use ente_auth::{
    code::{Code, Kind},
    codes::Generator,
    open_key, record,
};
use ente_core::crypto::{Key, SecretString};
use uuid::Uuid;

use crate::{Error, Replica, Result, replica::Row};

/// Safe list metadata. Unreadable records never fall back to their raw value.
#[derive(Clone)]
pub struct Item {
    pub id: Uuid,
    pub issuer: String,
    pub account: String,
    pub pinned: bool,
    pub tags: Vec<String>,
    pub kind: ItemKind,
}

/// Steam always uses five characters and 30 seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Totp { digits: u32, period: u32 },
    Steam,
    UnsupportedHotp,
    Malformed,
}

/// A single requested value. Keep it as text, including any leading zeroes.
pub struct DisplayCode {
    pub id: Uuid,
    pub value: SecretString,
    /// Exclusive expiration, in Unix seconds.
    pub valid_until: u64,
}

struct Record {
    item: Item,
    code: Option<Code>,
}

impl Record {
    fn read(id: Uuid, row: &Row, key: &Key) -> Option<Self> {
        let parsed = record::uri_line(row.data.as_deref(), row.header.as_deref(), key)
            .and_then(|line| Code::from_uri(&line));
        let Ok(code) = parsed else {
            return Some(Self::malformed(id));
        };
        if code.trashed {
            return None;
        }
        let kind = if matches!(code.kind, Kind::Hotp) {
            ItemKind::UnsupportedHotp
        } else {
            // Match Ente snapshot validation, including invalid Base32 and
            // generator parameters. Never retain the validation value.
            let Ok(generator) = code.generator() else {
                return Some(Self::malformed(id));
            };
            if i32::try_from(generator.period()).is_err() || code.generate(0).is_err() {
                return Some(Self::malformed(id));
            }
            match generator {
                Generator::Totp { digits, period, .. } => ItemKind::Totp { digits, period },
                Generator::Steam => ItemKind::Steam,
            }
        };
        let (pinned, tags) = code.display_preferences();
        let item = Item {
            id,
            issuer: code.issuer.clone(),
            account: code.account_name.clone(),
            pinned,
            tags: tags.to_vec(),
            kind,
        };
        Some(Self {
            item,
            code: (kind != ItemKind::UnsupportedHotp).then_some(code),
        })
    }

    fn malformed(id: Uuid) -> Self {
        Self {
            item: Item {
                id,
                issuer: String::new(),
                account: String::new(),
                pinned: false,
                tags: vec![],
                kind: ItemKind::Malformed,
            },
            code: None,
        }
    }
}

#[derive(Default)]
pub(crate) struct View(BTreeMap<Uuid, Record>);

impl View {
    pub fn open(saved: &Replica, master: &Key) -> Result<Self> {
        let Some(wrapped) = &saved.key else {
            return Ok(Self::default());
        };
        let key = open_key(wrapped, master).map_err(|_| Error::InvalidKey)?;
        Ok(Self(
            saved
                .rows
                .iter()
                .filter_map(|(&id, row)| Record::read(id, row, &key).map(|record| (id, record)))
                .collect(),
        ))
    }

    pub fn search(&self, query: &str) -> Vec<Item> {
        let lower = query.to_lowercase();
        let mut items: Vec<_> = self
            .0
            .values()
            .map(|record| &record.item)
            .filter(|item| {
                lower.split_whitespace().all(|word| {
                    item.issuer.to_lowercase().contains(word)
                        || item.account.to_lowercase().contains(word)
                        || item
                            .tags
                            .iter()
                            .any(|tag| tag.to_lowercase().contains(word))
                })
            })
            .cloned()
            .collect();
        items.sort_by_key(|item| !item.pinned);
        items
    }

    pub fn generate(&self, id: Uuid, time: u64) -> Result<DisplayCode> {
        let record = self.0.get(&id).ok_or(Error::UnknownId)?;
        let code = record.code.as_ref().ok_or(match record.item.kind {
            ItemKind::UnsupportedHotp => Error::UnsupportedHotp,
            _ => Error::Malformed,
        })?;
        let (value, valid_until) = code.generate(time).map_err(|_| Error::InvalidTime)?;
        Ok(DisplayCode {
            id,
            value: value.into(),
            valid_until,
        })
    }
}
