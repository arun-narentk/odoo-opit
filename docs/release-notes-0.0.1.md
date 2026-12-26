# 0.0.1, experimental

For Odoo 20.0. Offline: reads files, connects to nothing.

- `opit analyze`: N+1 suspicion, repeated queries, slow queries, high SQL time. HTML and JSON.
- `opit compare`: before and after, exit code for CI.
- `opit validate`: check profile files.
- `opit plan`: notes on a saved PostgreSQL JSON plan, with buffers, and a comparison of two plans.
- A plan can be shown under a finding, or added to a before and after comparison.

Not for production diagnosis. Measured by its author on controlled cases and two addons. One other developer tried it and was happy; no detailed feedback was recorded.
See [evidence](evidence/) for what was measured and what was not.
