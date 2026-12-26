mod extra;

fn main() {
    println!(
        "base|math={}|reg={}|git={}|extra={}|stamp={}",
        core_math::compute(7, 5),
        reg_greeting::greet(),
        git_stamp::stamp(),
        extra::extra_label(),
        env!("WARM_STAMP")
    );
}
