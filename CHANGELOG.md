# Changelog

All notable changes to Chrome Unlocker are documented here. The project follows semantic versioning for its own releases. Browser compatibility is version-specific and is listed per release.

## [2.0.0] 

**Status:** Release

### Highlights

- Rebranded and re-versioned the project as Chrome Unlocker 2.0.0.
- Fixed Edge extraction on current builds by adding the `IElevatorEdge3` interface and retaining v2/v1 fallbacks.
- Added Copilot key extraction for Edge through the Edge interface chain.
- Added autofill and history extraction for every supported browser.
- Added `--json`, `--txt`, `--path`, and `--browser` options.
- Added a new console with a custom banner and a cleaner status layout.

### Edge fixes and compatibility

- Added support for Edge's current `IElevatorEdge3` elevation interface (Edge 157 and later). Edge keeps the older `IElevator2Edge` and `IElevatorEdge` interfaces in its type library but no longer activates them; they return `E_NOINTERFACE`. The client now tries v3 first, then v2, then v1.
- The Edge call path now satisfies the caller-location validation introduced in Edge 157 because the payload executes inside the browser's own suspended host process, under the browser installation path.
- Copilot (`aster_app_bound_encrypted_key`) decryption now uses the same Edge interface fallback chain as the primary key.
- Verified primary-key decryption, Copilot-key decryption, and data extraction against Microsoft Edge 159.0.4402.55.


### Fixed

- Corrected the Edge v1 fallback to use the explicit `IElevatorEdge` IID instead of the configured IID slot.
- Prevented the v2 attempt from running after a successful v3 call.
- Profile selection also considers `Web Data` and `History`, so profiles with only autofill or history are not skipped.

