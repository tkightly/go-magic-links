# Changelog

## [0.4.2](https://github.com/tkightly/go-magic-links/compare/v0.4.1...v0.4.2) (2026-12-17)


### Bug Fixes

* **deps:** bump Go to 1.27.5 for GO-2026-7038 ([#52](https://github.com/tkightly/go-magic-links/issues/52)) ([c2b6e1c](https://github.com/tkightly/go-magic-links/commit/c2b6e1ce9bf009e2b6d0575cf10db3d8f8146ddc))

## [0.4.1](https://github.com/tkightly/go-magic-links/compare/v0.4.0...v0.4.1) (2026-12-04)


### Bug Fixes

* **deps:** update module modernc.org/sqlite to v1.64.0 ([#28](https://github.com/tkightly/go-magic-links/issues/28)) ([cd4b1d5](https://github.com/tkightly/go-magic-links/commit/cd4b1d5fc226ed37151003a34b76e9498f0d341e))

## [0.4.0](https://github.com/tkightly/go-magic-links/compare/v0.3.0...v0.4.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* the Allow hook now also runs during Verify (with Email, State and ExpiresAt set), so it must be a side-effect-free check.
* New returns an error for http:// LinkURL values on non-loopback hosts.
* SendLink and Verify return ErrNoClientIP when clientIP is empty or blank.

### Bug Fixes

* re-check Allow in Verify ([#47](https://github.com/tkightly/go-magic-links/issues/47)) ([a903658](https://github.com/tkightly/go-magic-links/commit/a90365828c98fcb9de784873341033435a97e9e8))
* reject empty clientIP and document it as the rate-limit trust boundary ([#42](https://github.com/tkightly/go-magic-links/issues/42)) ([b3260e6](https://github.com/tkightly/go-magic-links/commit/b3260e6bc074543917d7b87d687418b01902e80d))
* require https for LinkURL except loopback hosts ([#37](https://github.com/tkightly/go-magic-links/issues/37)) ([1ae74de](https://github.com/tkightly/go-magic-links/commit/1ae74de42c7d427ec1d04ab06c3fb2ca9c877fa8))

## [0.3.0](https://github.com/tkightly/go-magic-links/compare/v0.2.0...v0.3.0) (2026-12-04)


### Features

* optional device binding for links to prevent login CSRF ([#41](https://github.com/tkightly/go-magic-links/issues/41)) ([0ea33e0](https://github.com/tkightly/go-magic-links/commit/0ea33e0db143e5540fdccf48a12d7c97aec1ac63))
* optional idle expiry for sessions ([#44](https://github.com/tkightly/go-magic-links/issues/44)) ([39a0345](https://github.com/tkightly/go-magic-links/commit/39a034523850e29ef75452489786d8eb7dd25d5d))


### Bug Fixes

* add a global hourly cap on outgoing link emails ([#40](https://github.com/tkightly/go-magic-links/issues/40)) ([772ea6d](https://github.com/tkightly/go-magic-links/commit/772ea6d032c7bd1ca3858862c44eca2180e6757f))
* bound rate limiter memory ([#38](https://github.com/tkightly/go-magic-links/issues/38)) ([cd1d8f1](https://github.com/tkightly/go-magic-links/commit/cd1d8f1787d9e306a94aade11e9d57162ca512c8))
* check and record link rate limits atomically ([#39](https://github.com/tkightly/go-magic-links/issues/39)) ([b051d3a](https://github.com/tkightly/go-magic-links/commit/b051d3adc38a1b05017371000211fd7425dd6bcc))
* key per-address link limits by IP so others can't lock a user out ([#46](https://github.com/tkightly/go-magic-links/issues/46)) ([643cb97](https://github.com/tkightly/go-magic-links/commit/643cb9710ea54dd4706f6110b7aa59d89d15e7d5))
* reject malformed email addresses in SendLink ([#43](https://github.com/tkightly/go-magic-links/issues/43)) ([be965d6](https://github.com/tkightly/go-magic-links/commit/be965d644500e754b7c5eba7b0ecdce70cfacd92))
* revoke an address's other live links on successful Verify ([#36](https://github.com/tkightly/go-magic-links/issues/36)) ([05e111f](https://github.com/tkightly/go-magic-links/commit/05e111ffaf4569fe0cc51b91d832aa481e6b01c8))

## [0.2.0](https://github.com/tkightly/go-magic-links/compare/v0.1.0...v0.2.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* SignIn returns (string, error) instead of (int64, error); Session.UserID is a string and SignOutUser takes a string. Apps with integer IDs convert with strconv.FormatInt / strconv.ParseInt.

### Features

* make user IDs opaque strings ([237ec7c](https://github.com/tkightly/go-magic-links/commit/237ec7cec885c8c4812026b0d607dc00e29dd6d7))

## 0.1.0 (2026-11-22)


### Bug Fixes

* **ci:** run tests inline instead of via private shared workflow ([439478c](https://github.com/tkightly/go-magic-links/commit/439478cf7a79a43191e88a185987f5809fe86506))
* require go 1.27.4 to pick up the net/url fix ([ca41d76](https://github.com/tkightly/go-magic-links/commit/ca41d76f94908e037e58a9445e394e029e2bef94))


### Continuous Integration

* release with release-please and lint with shared go-lint ([6238ddc](https://github.com/tkightly/go-magic-links/commit/6238ddc49ba4058a2daf02e1d7211b9e753463ab))
