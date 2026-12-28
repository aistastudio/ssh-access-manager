//! Host-side application-lock fixture for the disposable managed transaction.
use super::{locked, AppLock, Options};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use ssh_access_core::Result;
use std::{
    io::{self, BufRead, Read, Write},
    time::Duration,
};

mod cleanup;

const PASSWORD: &str = "synthetic managed fixture password";
const IDLE_MINUTES: u16 = 1;
const MESSAGE_LIMIT: usize = 1024;

fn hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    id: String,
    plan: String,
    binding: String,
}

impl Binding {
    fn valid(&self) -> bool {
        hex(&self.id, 32) && hex(&self.plan, 64) && hex(&self.binding, 64)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Unlock,
    Cancel,
    Relock,
    Locked,
    Expire,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    id: String,
    plan: String,
    binding: String,
    mode: Mode,
}

struct LockedChallenge<'a, B> {
    gate: &'a AppLock,
    expected: Option<B>,
    locked_revision: u64,
    unlocked_revision: Option<u64>,
}

struct UnlockedRevision<'a> {
    gate: &'a AppLock,
    revision: u64,
}

impl UnlockedRevision<'_> {
    fn is_current(&self) -> bool {
        self.gate.current().is_ok_and(|session| {
            session.policy.is_some() && !session.blocked && session.revision == self.revision
        })
    }
}

impl<'a, B: PartialEq> LockedChallenge<'a, B> {
    fn issue(gate: &'a AppLock, expected: B) -> Result<Self> {
        let status = gate.current()?.status()?;
        if !status.enabled || !status.locked {
            return Err(locked());
        }
        Ok(Self {
            gate,
            expected: Some(expected),
            locked_revision: status.revision,
            unlocked_revision: None,
        })
    }

    fn unlock(&mut self) -> Result<()> {
        let status = self.gate.current()?.status()?;
        if !status.locked || status.revision != self.locked_revision {
            return Err(locked());
        }
        let status = self.gate.unlock(Some(PASSWORD), || false)?;
        if status.locked || self.locked_revision.checked_add(1) != Some(status.revision) {
            return Err(locked());
        }
        self.unlocked_revision = Some(status.revision);
        Ok(())
    }

    fn cancel(&mut self) {
        self.expected = None;
    }

    fn apply_mode(&mut self, mode: Mode) -> Result<()> {
        match mode {
            Mode::Cancel => self.cancel(),
            Mode::Relock => {
                self.gate.manual_lock()?;
            }
            Mode::Expire => advance_idle_clock(self.gate)?,
            Mode::Unlock | Mode::Locked => {}
        }
        Ok(())
    }

    fn redeem(&mut self, response: Option<&B>) -> Option<UnlockedRevision<'a>> {
        let expected = self.expected.take()?;
        let unlocked = UnlockedRevision {
            gate: self.gate,
            revision: self.unlocked_revision?,
        };
        (response == Some(&expected) && unlocked.is_current()).then_some(unlocked)
    }
}

fn new_gate() -> io::Result<(tempfile::TempDir, AppLock)> {
    let dir = tempfile::tempdir()?;
    let gate = AppLock::new(dir.path().into());
    gate.change(
        Options {
            enabled: true,
            minutes: IDLE_MINUTES,
            blur: false,
            touch: false,
        },
        "",
        PASSWORD,
    )
    .map_err(io::Error::other)?;
    gate.manual_lock().map_err(io::Error::other)?;
    Ok((dir, gate))
}

fn advance_idle_clock(gate: &AppLock) -> Result<()> {
    // Let AppLock evaluate the elapsed time when the challenge is redeemed.
    gate.state()?.activity -= Duration::from_secs(u64::from(IDLE_MINUTES) * 60);
    Ok(())
}

fn read_message<T: DeserializeOwned>(
    input: &mut impl BufRead,
    limit: usize,
) -> io::Result<Option<T>> {
    let mut line = Vec::new();
    input
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut line)?;
    if line.len() > limit || !line.ends_with(b"\n") {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&line).ok())
}

fn send(output: &mut impl Write, message: Value) -> io::Result<()> {
    writeln!(output, "MANAGED {message}")?;
    output.flush()
}

fn exchange(input: &mut impl BufRead, output: &mut impl Write) -> io::Result<()> {
    let denied = || json!({"approved": false});
    let Some(Begin {
        id,
        plan,
        binding,
        mode,
    }) = read_message(input, MESSAGE_LIMIT)?
    else {
        return send(output, denied());
    };
    let expected = Binding { id, plan, binding };
    if !expected.valid() {
        return send(output, denied());
    }

    let (_dir, gate) = new_gate()?;
    let mut challenge = LockedChallenge::issue(&gate, expected).map_err(io::Error::other)?;
    if !matches!(mode, Mode::Locked) {
        challenge.unlock().map_err(io::Error::other)?;
    }
    send(output, json!({"ready": true}))?;

    let response: Option<Binding> = read_message(input, MESSAGE_LIMIT)?;
    challenge.apply_mode(mode).map_err(io::Error::other)?;
    let approved = challenge.redeem(response.as_ref()).is_some();
    if let Some(response) = response.filter(|_| approved) {
        send(
            output,
            json!({"approved": true, "id": response.id, "plan": response.plan, "binding": response.binding}),
        )
    } else {
        send(output, denied())
    }
}

#[test]
#[ignore = "the disposable host acceptance harness supplies the managed challenge"]
fn managed_client() {
    assert_eq!(
        std::env::var("SSH_ACCESS_MANAGED_FIXTURE").as_deref(),
        Ok("1")
    );
    let mut output = io::stdout().lock();
    // The Rust test harness writes the test name before running this function.
    writeln!(output).unwrap();
    exchange(&mut io::stdin().lock(), &mut output).unwrap();
}

#[test]
#[ignore = "the disposable host acceptance harness supplies the cleanup review"]
fn cleanup_client() {
    assert_eq!(
        std::env::var("SSH_ACCESS_MANAGED_FIXTURE").as_deref(),
        Ok("1")
    );
    let mut output = io::stdout().lock();
    writeln!(output).unwrap();
    cleanup::exchange(&mut io::stdin().lock(), &mut output).unwrap();
}

fn binding() -> Binding {
    Binding {
        id: "a".repeat(32),
        plan: "b".repeat(64),
        binding: "c".repeat(64),
    }
}

#[test]
fn password_unlock_authorizes_the_exact_binding_once() {
    let (_dir, gate) = new_gate().unwrap();
    let target = binding();
    let mut challenge = LockedChallenge::issue(&gate, target.clone()).unwrap();
    challenge.unlock().unwrap();
    assert!(challenge.redeem(Some(&target)).is_some());
    assert!(challenge.redeem(Some(&target)).is_none());
    assert!(LockedChallenge::issue(&gate, target).is_err());
}

#[test]
fn locked_and_cancelled_challenges_cannot_be_used() {
    let (_dir, gate) = new_gate().unwrap();
    let target = binding();
    let mut challenge = LockedChallenge::issue(&gate, target.clone()).unwrap();
    assert!(challenge.redeem(Some(&target)).is_none());
    let mut challenge = LockedChallenge::issue(&gate, target.clone()).unwrap();
    challenge.unlock().unwrap();
    challenge.cancel();
    assert!(!gate.current().unwrap().blocked);
    assert!(challenge.redeem(Some(&target)).is_none());
}

#[test]
fn mismatched_binding_consumes_challenge() {
    let (_dir, gate) = new_gate().unwrap();
    let target = binding();
    let mut challenge = LockedChallenge::issue(&gate, target.clone()).unwrap();
    challenge.unlock().unwrap();
    let wrong = Binding {
        binding: "d".repeat(64),
        ..target.clone()
    };
    assert!(challenge.redeem(Some(&wrong)).is_none());
    assert!(challenge.redeem(Some(&target)).is_none());
}

#[test]
fn relock_invalidates_a_challenge_even_after_a_later_unlock() {
    let (_dir, gate) = new_gate().unwrap();
    let target = binding();
    let mut challenge = LockedChallenge::issue(&gate, target.clone()).unwrap();
    challenge.unlock().unwrap();
    gate.manual_lock().unwrap();
    gate.unlock(Some(PASSWORD), || false).unwrap();
    assert!(challenge.redeem(Some(&target)).is_none());
}

#[test]
fn idle_expiry_invalidates_an_unredeemed_challenge() {
    let (_dir, gate) = new_gate().unwrap();
    let target = binding();
    let mut challenge = LockedChallenge::issue(&gate, target.clone()).unwrap();
    challenge.unlock().unwrap();
    advance_idle_clock(&gate).unwrap();
    assert!(challenge.redeem(Some(&target)).is_none());
    assert!(gate.current().unwrap().blocked);
}
