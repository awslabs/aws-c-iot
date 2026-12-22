# Changelog

## [1.0.2] — 2026-12-22

### Fixes
- Fix secure tunnel messages failing to serialize when the stream id or connection id is 2^28 or more, and make decoding handle negative stream ids and reject truncated or over-long varints. The `AWS_IOT_ST_MAXIMUM_VARINT` macro, which set that 2^28 limit, was removed from the private serializer header.

## [1.0.0]

Official release of 1.0.0.
