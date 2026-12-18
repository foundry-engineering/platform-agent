# IVQEO runtime qualification worker

All IVQEO product source, dependencies, tests and deployment configuration are maintained in the private canonical repository `foundry-engineering/foundry-core`.

This existing public repository is retained solely as a CPU qualification worker. Its three tracked files select an immutable private Core commit, run that commit's qualification controller on the existing standard GitHub runner, and publish sanitized acceptance metrics. It contains no product implementation or private source artifacts.

The standard public runner provides the memory required by the approved local coding-model profile. No new repository, paid runner, external inference service or deployment is created. The existing read-only Core checkout credential is used with credential persistence disabled.

To qualify a runtime change, update `.core-runtime-request.json` to the immutable Core commit in a pull request. After this workflow succeeds, rerun the failed runtime-evidence/validate jobs in the private Core pull request. Core verifies the exact reviewed bootstrap, worker file set, successful model job and private runtime source fingerprint before merge.

Previous implementation and qualification evidence remain in Git history and the restore-tested repository backup. Product development continues exclusively in Core.
