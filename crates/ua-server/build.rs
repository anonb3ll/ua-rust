//! Embeds `static/app/` (the React Control Center built from `web/`) for the
//! web UI. Debug builds read the files at request time; release builds embed them.

fn main() {
    memory_serve::load_directory("./static");
}
