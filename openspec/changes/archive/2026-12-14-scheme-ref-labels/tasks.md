## 1. Labels

- [x] 1.1 `refresh.SecretLabels` answers `connection://` with no labels and `project://` with the labels of its reference when no store of that name is configured
- [x] 1.2 Tests: the gate decides an `egress.raw` and a project value `egress` without an ERROR or a label failure in the audit entry; another unknown scheme still errors
