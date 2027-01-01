use super::*;

fn report() -> Report {
    Report {
        reused: true,
        attempts: 3,
        identity: Some(IdentityKind::Helper),
        waiting: Duration::from_millis(7),
        connecting: Duration::from_nanos(8),
        signing_in: Duration::from_secs(9),
        transferring: Duration::ZERO,
    }
}

fn all() -> Vec<Message> {
    let text = String::from;
    let choices = [
        Choice::default(),
        Choice {
            identity: Some("/keys/one".into()),
            per_host: NonZeroUsize::new(5),
            proxy: Some(Proxy(text("http://p"))),
            redirects: Redirects::Refuse,
        },
    ];
    let mut all = vec![
        Message::Hello {
            wire: WIRE,
            version: text("1.2"),
        },
        Message::Call {
            shapes: [Some(Shape::Conversation), None, Some(Shape::Requests)],
            method: text("push"),
            request: vec![1, 2],
        },
        Message::Cancel,
        Message::Event(vec![3]),
        Message::Answer(vec![]),
        Message::Ask(7, Ask::Read),
        Message::Ask(8, Ask::Write(vec![4; PIECE])),
        Message::Ask(9, Ask::Finish),
        Message::Ask(u32::MAX, Ask::Drop),
        Message::Reply(1, Ok(Done::Opened(report()))),
        Message::Reply(1, Ok(Done::Data(vec![5, 6]))),
        Message::Reply(1, Ok(Done::Ready)),
    ];
    for service in SERVICES {
        for choice in choices.clone() {
            let address = text("ssh://host/path");
            all.push(Message::Ask(
                2,
                Ask::Open {
                    address,
                    service,
                    choice,
                },
            ));
        }
    }
    for kind in KINDS {
        let failure = Failure::new(kind, "a text");
        all.push(Message::Reply(3, Err(failure)));
        let failure = Failure::new(kind, "a text").with_server_words(b"no \x1b[1m way");
        all.push(Message::Reply(3, Err(failure.with_report(report()))));
    }
    all
}

/// Every message says the same after it was read, and nothing is left over.
#[test]
fn a_message_arrives_as_it_was_sent() {
    let sent: Vec<Vec<u8>> = all().iter().map(Message::encode).collect();
    let stream = sent.concat();
    let mut input = &stream[..];
    for bytes in &sent {
        let message = Message::read(&mut input).unwrap().expect("a message");
        assert!(message.encode() == *bytes);
    }
    assert!(Message::read(&mut input).unwrap().is_none());
}

/// A new kind of failure has to be added here as well, or it would arrive as nothing.
#[test]
fn every_kind_of_failure_has_a_number() {
    let listed = |kind| KINDS.contains(&kind);
    // No other kind may be missing from this match either.
    let next = |kind| match kind {
        FailureKind::Unreachable => Some(FailureKind::TimedOut),
        FailureKind::TimedOut => Some(FailureKind::ConnectionLost),
        FailureKind::ConnectionLost => Some(FailureKind::SignInRefused),
        FailureKind::SignInRefused => Some(FailureKind::ProxyRefused),
        FailureKind::ProxyRefused => Some(FailureKind::BadSetting),
        FailureKind::BadSetting => Some(FailureKind::ServerIdentity),
        FailureKind::ServerIdentity => Some(FailureKind::UnknownServer),
        FailureKind::UnknownServer => Some(FailureKind::ServerRefused),
        FailureKind::ServerRefused => Some(FailureKind::Protocol),
        FailureKind::Protocol => Some(FailureKind::Cancelled),
        FailureKind::Cancelled => Some(FailureKind::Busy),
        FailureKind::Busy => None,
    };
    let mut kind = Some(FailureKind::Unreachable);
    while let Some(one) = kind {
        assert!(listed(one), "{one:?}");
        kind = next(one);
    }
}

/// Whatever arrives is a message or an error, and a length costs no memory by itself.
#[test]
fn damaged_messages_are_refused() {
    for message in all() {
        let whole = message.encode();
        for end in 1..whole.len().min(200) {
            assert!(Message::read(&mut &whole[..end]).is_err(), "cut at {end}");
        }
        for place in 0..whole.len().min(200) {
            for value in [0, 1, 14, 127, 255] {
                let mut changed = whole.clone();
                changed[place] = value;
                let _ = Message::read(&mut &changed[..]);
            }
        }
        let mut longer = whole.clone();
        longer[3] = 255;
        assert!(Message::read(&mut &longer[..]).is_err());
    }
    let too_much = Message::Ask(1, Ask::Write(vec![0; PIECE + 1])).encode();
    assert!(Message::read(&mut &too_much[..]).is_err());
}
