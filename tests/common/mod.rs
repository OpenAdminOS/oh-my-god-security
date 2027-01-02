// Keep paths short enough for Unix sockets and Windows toolchains.
pub fn suffix() -> String {
    omgs::platform::random_nonce().unwrap()[..16].to_owned()
}
