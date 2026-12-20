# Labs

Work in progress, built to practice patterns beyond the main checks.
Nothing here has been applied to a production system.

- `least-privilege-aws/`: Terraform for an AWS role with a permission boundary and tag-based
  access control (ABAC), limited to one bucket. Reads require the object's existing project tag
  to match the role's; writes require the request to tag the object with the role's project.
  Parsed and syntax-checked; not applied to a real account.
- `jit-access/`: just-in-time privileged access with automatic expiry, no self-approval, a capped
  duration, a hash-chained audit log, and state saved between runs. A tampered state file is
  refused on load. Tested in `tests/test_jit_lab.py`.
