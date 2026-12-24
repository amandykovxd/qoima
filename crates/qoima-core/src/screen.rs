//! Screens as data.
//!
//! Each screen is a title, lines of content and the buttons that act on
//! it. The simulator prints them as text; the firmware will draw the same
//! values on its display. Building screens here, from the review model,
//! means both show exactly the same facts in the same order, and a test
//! can check what the user is asked to confirm.

use crate::amount::{format_btc, format_fee_rate};
use crate::network::Network;
use crate::review::{Destination, LockTime, Owner, Review};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// What a button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Accept what the screen shows (for a review: sign).
    Approve,
    /// Refuse it.
    Reject,
    /// Go on to the next screen.
    Next,
    /// Go back.
    Back,
}

/// A button: its label and its action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Button {
    /// Text on the button.
    pub label: &'static str,
    /// What pressing it does.
    pub action: Action,
}

/// One line of a screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// Plain text.
    Text(String),
    /// A label and its value.
    Field {
        /// The label.
        label: String,
        /// The value.
        value: String,
    },
    /// Something to look at twice.
    Warning(String),
}

/// A screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Screen {
    /// Title.
    pub title: String,
    /// Content, top to bottom.
    pub lines: Vec<Line>,
    /// Buttons, left to right.
    pub buttons: Vec<Button>,
}

const APPROVE: Button = Button { label: "Sign", action: Action::Approve };
const REJECT: Button = Button { label: "Reject", action: Action::Reject };
const OK: Button = Button { label: "OK", action: Action::Back };

fn field(label: &str, value: String) -> Line {
    Line::Field { label: String::from(label), value }
}

fn btc(sats: u64) -> String {
    format!("{} BTC", format_btc(sats))
}

/// A one-line warning shown on every screen of a mainnet account.
pub const MAINNET_WARNING: &str = "MAINNET: real bitcoin. qoima has not been audited yet.";

impl Screen {
    /// The review of a transaction: every output with its amount and
    /// whether it is change, then fee, fee rate and network, then the
    /// warnings. The only buttons are Sign and Reject.
    pub fn review(r: &Review) -> Screen {
        let mut lines = Vec::new();
        if r.network == Network::Bitcoin {
            lines.push(Line::Warning(String::from(MAINNET_WARNING)));
        }
        lines.push(field("Network", String::from(r.network.name())));
        for o in &r.outputs {
            let to = match &o.destination {
                Destination::Address(a) => a.clone(),
                Destination::NullData(d) => format!("OP_RETURN ({} bytes)", d.len()),
            };
            let who = match o.owner {
                Owner::External => String::from("send"),
                Owner::Change(i) => format!("change, ours (index {i})"),
                Owner::Receive(i) => format!("to self (receive index {i})"),
            };
            lines.push(field(&format!("Output {}", o.index), format!("{} {who}", btc(o.amount))));
            lines.push(Line::Text(to));
        }
        lines.push(field("Sending", btc(r.total_external)));
        lines.push(field("Fee", btc(r.fee)));
        lines.push(field("Fee rate", format!("{} sat/vB or more", format_fee_rate(r.fee_rate))));
        lines.push(field("Inputs", format!("{} ({})", r.inputs.len(), btc(r.total_in))));
        if let Some(lt) = r.lock_time {
            lines.push(field(
                "Lock time",
                match lt {
                    LockTime::Height(h) => format!("block {h}"),
                    LockTime::Time(t) => format!("unix time {t}"),
                },
            ));
        }
        if r.rbf {
            lines.push(field("Replaceable", String::from("yes (RBF)")));
        }
        lines.push(field("Txid", r.txid.to_hex()));
        for w in &r.warnings {
            lines.push(Line::Warning(format!("{w}")));
        }
        Screen { title: String::from("Sign transaction?"), lines, buttons: vec![REJECT, APPROVE] }
    }

    /// An address to receive to.
    pub fn receive(network: Network, address: &str, index: u32) -> Screen {
        let mut lines = Vec::new();
        if network == Network::Bitcoin {
            lines.push(Line::Warning(String::from(MAINNET_WARNING)));
        }
        lines.push(field("Network", String::from(network.name())));
        lines.push(field("Index", format!("{index}")));
        lines.push(Line::Text(String::from(address)));
        Screen { title: String::from("Receive"), lines, buttons: vec![OK] }
    }

    /// A screen with a title and lines and an OK button.
    pub fn info(title: &str, lines: Vec<Line>) -> Screen {
        Screen { title: String::from(title), lines, buttons: vec![OK] }
    }

    /// A question with a Reject and a confirm button.
    pub fn confirm(title: &str, lines: Vec<Line>, confirm_label: &'static str) -> Screen {
        Screen {
            title: String::from(title),
            lines,
            buttons: vec![REJECT, Button { label: confirm_label, action: Action::Approve }],
        }
    }

    /// The screen as plain text, as the simulator prints it.
    pub fn to_text(&self) -> String {
        let mut s = format!("== {} ==\n", self.title);
        for l in &self.lines {
            match l {
                Line::Text(t) => s.push_str(&format!("  {t}\n")),
                Line::Field { label, value } => s.push_str(&format!("  {label}: {value}\n")),
                Line::Warning(w) => s.push_str(&format!("  ! {w}\n")),
            }
        }
        let buttons: Vec<String> = self.buttons.iter().map(|b| format!("[{}]", b.label)).collect();
        s.push_str(&format!("  {}\n", buttons.join(" ")));
        s
    }
}
