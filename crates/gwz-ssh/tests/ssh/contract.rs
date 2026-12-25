use std::time::Duration;

use gwz_connect::Shape;
use gwz_connect_testkit::{contract, far_end};
use gwz_ssh::{Limits, Settings, Ssh};

use crate::far::stand_in::Mood;
use crate::far::{Far, Scenes};

#[test]
fn it_keeps_the_contract() {
    let far = Far::new("contract", Mood::Signs, far_end(Shape::Conversation));
    let scenes = Scenes::new(&far);
    // Longer than Windows takes to find a port closed.
    let connector = Ssh::new(Settings {
        limits: Limits {
            silence: Some(Duration::from_secs(4)),
            ..Limits::default()
        },
        ..far.settings()
    });
    let key = far.key_file("chosen", 2);
    contract(&connector, &|scene| scenes.address(scene), Some(&key));
}
