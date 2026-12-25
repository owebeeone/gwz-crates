use gwz_connect::Shape;
use gwz_connect_testkit::{contract, far_end};

use crate::far::stand_in::Mood;
use crate::far::{Far, Scenes};

#[test]
fn it_keeps_the_contract() {
    let far = Far::new("contract", Mood::Signs, far_end(Shape::Conversation));
    let scenes = Scenes::new(&far);
    contract(&far.connector(), &|scene| scenes.address(scene), None);
}
