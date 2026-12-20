# Contributing

- **Never commit firmware** (`.mcusw`, `.ppm_*`, `.image_*`), ROM dumps,
  phone-memory images, keystores, or secrets. Bring your own firmware locally.
- Keep status claims honest and milestone-based: say which model, which
  firmware version, and whether it was proven on desktop or on a real phone.
  A file check passing or an LCD powering on is not "boots".
- Label hardware models/HLE shortcuts as models in code and reports; do not
  present them as proven hardware behaviour.
- Default builds must stay redistributable: do not enable the `unicorn`
  feature in release builds.
- By contributing you agree your contribution is GPL-3.0-or-later.
