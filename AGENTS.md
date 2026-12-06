Start with doc/arch.md for how the pieces fit together.

# Code

- Keep the code simple and its doc comments current. Link to doc/ for
  background instead of repeating it.
- Pass values that belong together as one parameter (a struct), not as
  several.
- Update the matching files in doc/ along with the code.
- Keep the packet hot path lean: anything only an error log needs is computed
  inside the error branch.
- Run `cargo fmt` before handing in changes.

# Tests

Test non-trivial logic only, not constants or obvious behavior.

For functions that map inputs to outputs, list the cases in a table and loop
over them, naming the case in the assertion message:

```rs
#[test]
fn test_clamp_mtu() {
    let cases = [(1500, 1360), (1360, 1360), (1280, 1280)];
    for (input, expected) in cases {
        assert_eq!(clamp_mtu(input), expected, "clamp_mtu({input})");
    }
}
```
