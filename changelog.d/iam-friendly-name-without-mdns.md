### Bug fixes
 * `nm_iam_load_state()` no longer fails on a device whose platform has no
   mDNS support when the IAM state has a friendly name. The friendly name is
   kept in the state and served by `GET /iam/device-info`, but is not
   advertised over mDNS.
