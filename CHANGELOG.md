# Changelog

## [0.6.6](https://github.com/layervai/qurl-python/compare/v0.6.5...v0.6.6) (2027-01-01)


### Bug Fixes

* **ci:** restrict token permissions and clean up client tests ([#209](https://github.com/layervai/qurl-python/issues/209)) ([43bd7d8](https://github.com/layervai/qurl-python/commit/43bd7d87b4dce8d004bbec03cedea6684f1ac35b))

## [0.6.5](https://github.com/layervai/qurl-python/compare/v0.6.4...v0.6.5) (2026-12-23)


### Bug Fixes

* verify all managed batch items without splitting requests ([#207](https://github.com/layervai/qurl-python/issues/207)) ([8cd9327](https://github.com/layervai/qurl-python/commit/8cd932745adfe2392622aac82b7a6a69e86967b4))

## [0.6.4](https://github.com/layervai/qurl-python/compare/v0.6.3...v0.6.4) (2026-12-22)


### Features

* verify managed link issuance in sync and async clients ([#205](https://github.com/layervai/qurl-python/issues/205)) ([70e1c92](https://github.com/layervai/qurl-python/commit/70e1c92f6d2c62b7020e8aeeb2d5fa78bf4c57c8))

## [0.6.3](https://github.com/layervai/qurl-python/compare/v0.6.2...v0.6.3) (2026-12-15)


### Features

* add account-sync APIs and resource link defaults ([#187](https://github.com/layervai/qurl-python/issues/187)) ([f863b5d](https://github.com/layervai/qurl-python/commit/f863b5dff04ba4616890819ca20d46780f7d49a8))

## [0.6.2](https://github.com/layervai/qurl-python/compare/v0.6.1...v0.6.2) (2026-11-29)


### Documentation

* highlight qURL invisibility in PyPI summary ([#201](https://github.com/layervai/qurl-python/issues/201)) ([a60734f](https://github.com/layervai/qurl-python/commit/a60734fa52d7b8f4e59b5d329162960d32d81011))
* lead README with qURL invisibility and controlled access ([#200](https://github.com/layervai/qurl-python/issues/200)) ([516187d](https://github.com/layervai/qurl-python/commit/516187d7daac9877d0b8dfacd6f1941ba0576996))

## [0.6.1](https://github.com/layervai/qurl-python/compare/v0.6.0...v0.6.1) (2026-11-17)


### Bug Fixes

* stop retries for writes without replay protection ([#194](https://github.com/layervai/qurl-python/issues/194)) ([26d2c5c](https://github.com/layervai/qurl-python/commit/26d2c5c5d770deb79e03f30fc1e9b24b8d6b3304))

## [0.6.0](https://github.com/layervai/qurl-python/compare/v0.5.1...v0.6.0) (2026-11-15)


### ⚠ BREAKING CHANGES

* Use HTTPS for remote base URLs. Plain HTTP remains available for local development on loopback.

### Bug Fixes

* require secure SDK base URLs ([#192](https://github.com/layervai/qurl-python/issues/192)) ([0446c5b](https://github.com/layervai/qurl-python/commit/0446c5b48e6d02ef50034548c7eeaeaa42f41216))

## [0.5.1](https://github.com/layervai/qurl-python/compare/v0.5.0...v0.5.1) (2026-11-15)


### Features

* support scheduled invitations ([#190](https://github.com/layervai/qurl-python/issues/190)) ([8222a63](https://github.com/layervai/qurl-python/commit/8222a636d1d82811ee9841df6e0facbc75ce99b1))

## [0.5.0](https://github.com/layervai/qurl-python/compare/v0.4.0...v0.5.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* send the required public resource name ([#185](https://github.com/layervai/qurl-python/issues/185))
* list_access_codes no longer accepts limit or cursor, and list_access_codes_all no longer accepts page_size. The API does not support these parameters. Remove them from calls.
* **client:** adopt the kind-first credential API ([#133](https://github.com/layervai/qurl-python/issues/133))

### Features

* align resource identity and sharing with Go SDK ([#169](https://github.com/layervai/qurl-python/issues/169)) ([91018dd](https://github.com/layervai/qurl-python/commit/91018dd645613e4a5d506eab620597f29a4bff6e))
* **client:** adopt the kind-first credential API ([#133](https://github.com/layervai/qurl-python/issues/133)) ([b5c579b](https://github.com/layervai/qurl-python/commit/b5c579b67fbad0d2c9989a404cf3c9c4dd0d3101))
* paginate the contract list APIs in both clients ([#174](https://github.com/layervai/qurl-python/issues/174)) ([0a8f7e4](https://github.com/layervai/qurl-python/commit/0a8f7e43f13a3a90776d48e9715a75959cee083f))
* send the required public resource name ([#185](https://github.com/layervai/qurl-python/issues/185)) ([0ea8726](https://github.com/layervai/qurl-python/commit/0ea8726d9f5c8f2eb9c6604fe8a66e79aa8f9206))


### Bug Fixes

* avoid replaying uncertain POST and PATCH operations ([#177](https://github.com/layervai/qurl-python/issues/177)) ([717f8ec](https://github.com/layervai/qurl-python/commit/717f8ecd61ae8a8b7bd1b9dd1780436debd8405d)), closes [#71](https://github.com/layervai/qurl-python/issues/71) [#20](https://github.com/layervai/qurl-python/issues/20)
* **ci:** allow generated release PR titles ([#189](https://github.com/layervai/qurl-python/issues/189)) ([ebfe45d](https://github.com/layervai/qurl-python/commit/ebfe45d469cdafeaa7f753b2cf7ffefa38a278e2))
* match the unpaginated access-code list contract ([#178](https://github.com/layervai/qurl-python/issues/178)) ([8254f75](https://github.com/layervai/qurl-python/commit/8254f75ff5d7efd7978e9e258dfc1f1d8e5bdf54))
* redact invalid resolve tokens before transport ([#171](https://github.com/layervai/qurl-python/issues/171)) ([b7f3546](https://github.com/layervai/qurl-python/commit/b7f3546978b5a40fc603211731158bac739346ed))
* require the LangChain Python 3.14 import fix ([#175](https://github.com/layervai/qurl-python/issues/175)) ([9a7f274](https://github.com/layervai/qurl-python/commit/9a7f2745b43261b64fee943907ad8ae1753ddd47))
* validate connector lookups by immutable slug ([#168](https://github.com/layervai/qurl-python/issues/168)) ([2b68486](https://github.com/layervai/qurl-python/commit/2b68486b32a8b24ff2486640f0cd8541ff962350))
* validate single-token management IDs before transport ([#172](https://github.com/layervai/qurl-python/issues/172)) ([2b40d5d](https://github.com/layervai/qurl-python/commit/2b40d5dd3826cb8c42a556e11b103660872a07aa))


### Documentation

* explain qURL sharing workflows in Python ([#167](https://github.com/layervai/qurl-python/issues/167)) ([4770030](https://github.com/layervai/qurl-python/commit/47700308e531bb9e7507a45c6d68038d663a4a85))

## [0.4.0](https://github.com/layervai/qurl-python/compare/v0.3.0...v0.4.0) (2026-10-08)


### ⚠ BREAKING CHANGES

* preserve canonical resource quotas and monthly usage ([#157](https://github.com/layervai/qurl-python/issues/157))

### Bug Fixes

* preserve canonical resource quotas and monthly usage ([#157](https://github.com/layervai/qurl-python/issues/157)) ([e017e78](https://github.com/layervai/qurl-python/commit/e017e7807c5012a93de387ec73a57043d1028806))

## [0.3.0](https://github.com/layervai/qurl-python/compare/v0.2.2...v0.3.0) (2026-09-08)


### ⚠ BREAKING CHANGES

* stop reporting a retired per-resource qURL quota ([#154](https://github.com/layervai/qurl-python/issues/154))
* remove HTTP agent bootstrap ([#121](https://github.com/layervai/qurl-python/issues/121))

### Bug Fixes

* **ci:** assert the review origin's destination, not an exact URL ([#148](https://github.com/layervai/qurl-python/issues/148)) ([9ee30fb](https://github.com/layervai/qurl-python/commit/9ee30fb74aa64a2297a2b37ef4078cf5e4a34919))
* stop reporting a retired per-resource qURL quota ([#154](https://github.com/layervai/qurl-python/issues/154)) ([4bd33c0](https://github.com/layervai/qurl-python/commit/4bd33c00e5cb9ad6c186a148ac1e31f23128c5e3))


### Code Refactoring

* remove HTTP agent bootstrap ([#121](https://github.com/layervai/qurl-python/issues/121)) ([1838fe8](https://github.com/layervai/qurl-python/commit/1838fe8c6aad523b50974067addff03f416fecf3))

## [0.2.2](https://github.com/layervai/qurl-python/compare/v0.2.1...v0.2.2) (2026-07-05)


### Features

* add portal-verb API surface mirroring qurl-go ([#95](https://github.com/layervai/qurl-python/issues/95)) ([2b5c96d](https://github.com/layervai/qurl-python/commit/2b5c96d4c5deed6368cc088cf9a18b9e2e0ed18e))

## [0.2.1](https://github.com/layervai/qurl-python/compare/v0.2.0...v0.2.1) (2026-06-28)


### Bug Fixes

* rename PyPI distribution to qurl-python ([#89](https://github.com/layervai/qurl-python/issues/89)) ([7f44987](https://github.com/layervai/qurl-python/commit/7f449873ce0cd32a26bc6b9b68848d3393e29740))
* use UUIDv7 idempotency keys for retries ([#79](https://github.com/layervai/qurl-python/issues/79)) ([400e197](https://github.com/layervai/qurl-python/commit/400e1971644b82e2101f44975250d2d8fc519ff6))


### Documentation

* drop "firewall" terminology ([#74](https://github.com/layervai/qurl-python/issues/74)) ([337632a](https://github.com/layervai/qurl-python/commit/337632aad5b708df14a4293ac58272822b187fed))

## [0.2.0](https://github.com/layervai/qurl-python/compare/v0.1.0...v0.2.0) (2026-06-06)


### ⚠ BREAKING CHANGES

* sync qURL API contract ([#69](https://github.com/layervai/qurl-python/issues/69))
* restructure QURL type — add AccessToken type ([#13](https://github.com/layervai/qurl-python/issues/13))

### Features

* **ci:** add Slack notifications for build success/failure ([#14](https://github.com/layervai/qurl-python/issues/14)) ([5687eda](https://github.com/layervai/qurl-python/commit/5687eda7f9d3c96e87872f069913f98d36c6104a))
* **ci:** adopt fleet issue-template + priority-enforcement pattern ([#38](https://github.com/layervai/qurl-python/issues/38)) ([133aad8](https://github.com/layervai/qurl-python/commit/133aad80b8af91b242535f6413758084945f2af6))
* initial Python SDK setup ([#1](https://github.com/layervai/qurl-python/issues/1)) ([198966a](https://github.com/layervai/qurl-python/commit/198966a3f5145bc804c3753d9aa5fe63ba1d1d93))
* restructure QURL type — add AccessToken type ([#13](https://github.com/layervai/qurl-python/issues/13)) ([029ce0d](https://github.com/layervai/qurl-python/commit/029ce0d60e621d72b7514af58fda85afd6a05484))
* sync qURL API contract ([#69](https://github.com/layervai/qurl-python/issues/69)) ([8104f24](https://github.com/layervai/qurl-python/commit/8104f24f9e383d0997dd593af9af03f776df0fa6))


### Bug Fixes

* **ci:** use jq for Slack notification payload ([#15](https://github.com/layervai/qurl-python/issues/15)) ([fa97b05](https://github.com/layervai/qurl-python/commit/fa97b053ba3ffbc1db86168d9297f8eea5361f10))


### Documentation

* rebrand QURL → qURL across user-facing surfaces ([#40](https://github.com/layervai/qurl-python/issues/40)) ([9c88024](https://github.com/layervai/qurl-python/commit/9c88024fdd5f74be7e05ee2615aaa595c0eff1b7))

## Changelog
