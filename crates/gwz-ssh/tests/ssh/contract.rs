use std::time::Duration;

use gwz_connect::Shape;
use gwz_connect_testkit::{contract, far_end};
use gwz_ssh::{Settings, Ssh};

use crate::far::stand_in::Mood;
use crate::far::{Far, Scenes};

#[test]
fn it_keeps_the_contract() {
    let far = Far::new("contract", Mood::Signs, far_end(Shape::Conversation));
    let scenes = Scenes::new(&far);
    // Longer than Windows takes to find a port closed.
    let connector = Ssh::new(Settings {
        connect_limit: Some(Duration::from_secs(4)),
        ..far.settings()
    });
    contract(&connector, &|scene| scenes.address(scene), None);
}
