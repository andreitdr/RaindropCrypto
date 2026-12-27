# Camera effects

Background blur and background replacement for a camera in a call: the crate `crates/raindrop_video`, how the client
reaches it, and what it costs per frame. It shares this workspace and its build with the encryption core, and nothing
else.

## Contents

- [Where the effects run](#where-the-effects-run)
  - [Why this is Rust, in this workspace](#why-this-is-rust-in-this-workspace)
  - [What crosses the boundary](#what-crosses-the-boundary)
- [The three surfaces](#the-three-surfaces)
  - [Control, over flutter_rust_bridge](#control-over-flutter_rust_bridge)
  - [Frames on Apple, as plain C](#frames-on-apple-as-plain-c)
  - [Frames on Android, over JNI](#frames-on-android-over-jni)
  - [When the processor panics](#when-the-processor-panics)
- [The frame pipeline](#the-frame-pipeline)
  - [The frame](#the-frame)
  - [Two clocks](#two-clocks)
  - [The mask](#the-mask)
  - [Blur](#blur)
  - [Background replacement](#background-replacement)
  - [Colour](#colour)
- [Performance](#performance)
  - [The degradation ladder](#the-degradation-ladder)
  - [What it actually costs](#what-it-actually-costs)
- [Segmentation](#segmentation)
  - [The two segmenters](#the-two-segmenters)
  - [The model](#the-model)
  - [A build without the model](#a-build-without-the-model)
- [Tests](#tests)
- [Related](#related)

## Where the effects run

The crate builds for all five of the client's targets. The app offers the effects on macOS, iOS and Android: on
Windows and Linux it has nowhere in the capture chain to put a processor
([its voice doc](../../RaindropClient/docs/voice.md#camera-effects)).

### Why this is Rust, in this workspace

The Flutter media library has **no way to touch a camera frame from Dart**. Its method channel has `captureFrame`,
`getSources` and the frame cryptor, and nothing that hands over pixels. The work has to happen in native code,
reached from the capture pipeline.

Written once in Rust, and carried by the build hook that already ships the encryption core, the effects need one
segmentation implementation, one model and one set of tests where there would have been five. The native code per
platform is a shim that hands over pointers.

This does widen the scope of a repository whose name says crypto. The alternative was a fourth top-level project,
which costs a second CI matrix and a second set of docs for a tidier name, and a second builder package would have
been needed either way.

### What crosses the boundary

**Frames never reach Dart.** The client holds a handle to an `Effects` and the address of a C function. The
platform's capture pipeline calls that function for every frame, with the handle as its context, and the planes are
rewritten where they lie. That gives three things:

- There is no second track and no copy of the picture, so **the frame cryptor never notices**. The effects are
  separate from the end-to-end encryption and could not weaken it even if they were wrong.
- There is no BGRA-to-I420 round trip, the dominant cost in the other obvious design (about 8 ms per frame per core
  at 1080p).
- The published track keeps its identity, so nothing is renegotiated when an effect is switched on or off in a call.

## The three surfaces

The effects are reached through `raindrop_crypto_ffi`, the library the encryption core already ships (its
`Cargo.toml` depends on `raindrop_video`). A second library would have meant a second build hook, a second codegen
and a second `.so` to keep in step, for two crates that have to be in the app together anyway.

### Control, over flutter_rust_bridge

`src/api/video.rs` is what Dart calls:

| Function | Does |
|---|---|
| `video_effects_capabilities()` | Says whether a model is bundled, and which backend. The UI reads this and does not guess from the platform |
| `video_effects_process_address()` | Returns the address of the per-frame C function, as an integer |
| `video_effects_create(config)` | Opens effects and returns a handle. **Fails with `Unsupported` when no model is bundled** |
| `video_effects_update(handle, config)` | Changes the effect under a running camera |
| `video_effects_set_background_file(handle, path)` | Decodes a picture in Rust, so a 4K photograph is not 24 MB of Dart list |
| `video_effects_stats(handle)` | Frames, masks, whether the ladder has stepped down (`degraded`) and how often (`degradations`) |
| `video_effects_destroy(handle)` | Releases the effects and the segmentation thread |

`VideoEffectsConfig` holds `kind` (0 none, 1 blur, 2 replace), `blur_strength` and `mask_hz`. Failures are a flat
`VideoFailure` whose `kind` is `Unsupported`, `BadImage`, `BadHandle` or `Other`.

The handle is a plain `u64`, not a flutter_rust_bridge opaque object, because it travels through a Dart `int` into
platform code that knows nothing about Rust. It indexes a `static Mutex<HashMap<u64, Effects>>`. The per-frame path
takes that lock with **`try_lock`, never `lock`**, so the capture thread cannot block behind a configuration change.
One frame left alone is invisible; a stalled camera is not.

### Frames on Apple, as plain C

`src/c_api.rs` has one `#[unsafe(no_mangle)]` function, `raindrop_video_process_i420`, of this type:

```rust
pub type ProcessI420 = unsafe extern "C" fn(
    context: i64, y: *mut u8, y_stride: i32, u: *mut u8, u_stride: i32,
    v: *mut u8, v_stride: i32, width: i32, height: i32) -> i32;
```

`0` means the frame was processed. Every negative value means it was left *exactly* as it arrived:

| Code | Meaning |
|---|---|
| `-1` | A width, height or stride that is not positive |
| `-2` | A frame `I420FrameMut::new` would not accept |
| `-3` | Not processed: the effects were busy, the handle is gone, or processing failed (no background chosen, or a [panic inside the effects](#when-the-processor-panics)) |
| `-4` | Android only: a plane that cannot be what it claims |
| `-5` | A panic anywhere else in the call |

**The caller does not have to handle a negative return as an error.** Passing the frame on untouched is always the
right fallback.

Apple's native side reaches the function by address, so it holds no Raindrop symbol and links against nothing in this
workspace. It would work as well with any other processor.

### Frames on Android, over JNI

`src/jni_api.rs` does the same for Android, which cannot call an address. Frames arrive in Java, their planes are
`ByteBuffer`s, and only JNI can turn one into a pointer. The symbol is exported from this library and bound by name:

```
com.raindrop.video.NativeFrameProcessor.processI420
```

**That Java class name is a contract this workspace owns.** It is in a package of its own, not the client plugin's,
so nothing here encodes the client's internals. The client declares the class in that package and calls
`System.loadLibrary("raindrop_crypto_ffi")`. Changing the name or the signature on one side breaks the binding at the
first frame, so change both together.

Each plane is passed as its buffer **plus an offset**. A cropped or scaled I420 buffer is a view whose `position()` is
not zero, while `GetDirectBufferAddress` answers for the whole region. Nothing from the JVM is trusted: a buffer that
is not direct, or is too small for the dimensions claimed, is reported as `-4` and the frame goes through untouched.

The `jni` dependency exists for this one function, which is why it is under
`[target.'cfg(target_os = "android")'.dependencies]`.

### When the processor panics

A panic must not unwind out of an `extern "C"` function, which would abort the app. It is caught in two places:

- Around the effects themselves (`process_in` in `api/video.rs`). The effects that panicked are dropped, since their
  state cannot be trusted after an unwind, and their segmentation thread stops with them. That frame returns `-3`, and
  so does every later one, because the handle is gone.
- Around the whole call (`catch_unwind` in `c_api::guarded`, and `with_env` for JNI). Anything that gets that far
  returns `-5` and costs one frame, not the process.

If a panic does poison the lock on the handle map, the next caller recovers the lock and clears the flag. Otherwise
every later call would fail and the effects would silently stop.

## The frame pipeline

### The frame

`frame::I420FrameMut` is the crate's **only `unsafe`**. I420 is what every camera pipeline Raindrop touches produces:
a full-size luma plane and two half-size chroma planes, each with its own stride that may be wider than the picture.

The whole crate depends on two rules:

- **Every access goes through `row` / `row_mut`**, which return a slice exactly as wide as the picture and panic for
  a row past its height. The stride padding belongs to whoever allocated the frame. Writing into it corrupts memory,
  not the image, so it would not show up as a bad picture. `stride_padding_is_never_touched` is the test.
- **Chroma planes are half-size rounded *up*.** A 641-wide frame has 321 chroma columns, not 320. Every off-by-one in
  this crate lives in that rounding, which is why `odd_dimensions_do_not_panic` covers 1×1, 3×5, 5×3, 7×7, 2×1 and
  641×361.

`new` takes raw pointers and documents what the caller must guarantee. What it can check, it does: null planes, zero
dimensions and a stride narrower than its plane are `Error::BadFrame`. `from_slices` is the safe constructor the
tests use.

### Two clocks

| | What runs | Where |
|---|---|---|
| Every frame | The composite: blur or replace, blended through the mask | The capture thread |
| `mask_hz` times a second (15 by default) | Segmentation | A worker thread |

They are out of step on purpose. Segmentation costs an order of magnitude more than compositing, and a person does
not move far in 60 ms, so running it at the frame rate would spend almost all of the budget for almost no
improvement.

**The capture thread never waits for a mask.** It composites against the newest one that has arrived. A slow segmenter
makes the mask lag, which `mask::SMOOTHING` already covers for, and drops no frames.

The request channel holds exactly one square. If the worker is still busy, the offer is declined. That is the normal
state under load, not an error. A queue would mean compositing against masks that are already stale, and under
sustained overload it would grow without bound.

**Until the first mask arrives, frames pass through untouched.** The alternative is blurring a person who has not been
found yet, which looks like a broken camera. `Stats::masks` tells the UI to hold a preview back until the effect is
really working.

### The mask

The model works at its own small size, so a mask is much coarser than the frame. Two things stop that looking wrong:

- **Bilinear upscaling**, sampling at pixel *centres*. Sampling at corners shifts the mask by half a source pixel,
  which at this scale is several pixels of frame and reads as the blur being offset from the person.
  `a_scaled_mask_stays_centred` asserts the symmetry that only holds if this is right.
- **Temporal smoothing** at `SMOOTHING = 0.6`. Without it, a mask recomputed every few frames makes the edge visibly
  crawl. The price is a little lag, as the constant's doc comment records.

The blend rounds, and rounding stalls one short: blending 1 towards 0 at 0.6 gives 0.6, which rounds back to 1
forever. Left alone, a mask would never quite reach full background, and the blur would stay a shade off wherever it
should have faded out completely. `smooth_towards` steps the last unit by hand.

### Blur

The blur is three passes of a **separable box blur**, not a Gaussian. At these radii the two cannot be told apart by
eye. Each pass is a running sum, so a pixel costs one add and one subtract however wide the window is, and that is
what fits the per-frame budget. Edges clamp to the outermost pixel, which keeps the border from darkening towards an
imaginary black surround.

The radius is a **fraction of the frame's height** (`blur::radius_for`): `blur_strength`, 0 to 1 and 0.7 by default,
times at most 6%. The effect then looks the same at every capture resolution, where a fixed pixel radius is heavy at
360p and barely visible at 1080p.

Two details are there for speed and worth not undoing. Both are measured in
[What it actually costs](#what-it-actually-costs).

- **The window mean is a reciprocal multiply, not a division.** At 540p there are about 4.7 million `sum / window` per
  frame, and an integer division costs an order of magnitude more than a multiply. `blur::Reciprocal` is the textbook
  `floor(sum * ceil(2^32 / window) / 2^32)`. It is **exact**, so the blurred planes stay byte for byte what the
  division gave. `the_reciprocal_divides_exactly` checks it.
- **The vertical pass carries 32 columns at a time.** Walking a single column touches a new cache line for every
  pixel. With a block, each line that is loaded serves all 32, and the inner loops become contiguous runs the compiler
  can vectorise. `blocking_the_vertical_pass_changes_nothing` pins the result against a plain column-at-a-time pass,
  short last block included.

### Background replacement

A replacement image is converted to I420 **once**, at the frame's size, and cached. Converting a whole picture from
RGB to YUV on every frame would cost more than the blur. The cache is keyed by the size it was built for, so a
resolution change rebuilds it and nothing else notices.

The image is scaled to cover and centre-cropped, like CSS `background-size: cover`, so any aspect ratio fills the
picture without being stretched. The crate reads JPEG, PNG and WebP.

Asking to replace the background with no picture chosen is `Error::NoBackground`, not a quiet fall back to blur. The
user asked for a background and would otherwise be shown their real room.

### Colour

Effects work directly on I420. The blur and the composite never leave it, which is most of why they fit the budget.
The segmentation model wants a small square of RGB, so there is exactly **one** conversion per mask update (not per
frame), over that square and not the whole picture. It is BT.601 limited range throughout, which is what a webcam
produces.

## Performance

### The degradation ladder

The ladder decides what to give up when a device cannot keep up. It is in the crate and not in the UI because only
here is the real cost known, and because the decision has to be made inside the frame loop.

| Step | Gives up |
|---|---|
| `HalfMaskRate` | Segmentation runs at half the configured rate |
| `CoarseBlur` | Half rate, and a quarter of the blur radius |
| `Off` | The effect entirely, reported so the UI can say so |

The order gives up the **picture before the motion**. Dropping frames is never one of the steps.

A step takes `Budget::RUN` (30) consecutive frames over *twice* the budget, which is 5 ms by default
(`Config::frame_budget`). Any frame under that resets the count, because a first frame touching cold caches, or one
scheduling hiccup, must not permanently turn the effect off. `one_slow_frame_does_not_degrade_anything` is that test.
The ladder only goes down: an `Effects` that has stepped stays there until it is destroyed.

### What it actually costs

Measured on an Apple-silicon Mac, with blur and otherwise `Config::default()`, timing `Effects::process` on the
calling thread at 24 fps with the segmentation worker running beside it:

| Capture | p50 | p95 | Ladder |
|---|---|---|---|
| 640×360 | 2.5 ms | 3.8 ms | never steps |
| 960×540 (the default) | 5.7 ms | 8.2 ms | never steps |
| 1280×720 | 12.5 ms | 14.0 ms | never steps |

`EffectKind::None` takes about 300 ns, which is the frame boundary and nothing else.

These numbers are from **after** the reciprocal multiply and the 32-column vertical pass described under
[Blur](#blur). Before them the ladder stepped all the way down at 720p. Together they took 540p from 7.8 ms to 5.7 ms,
and 720p from 14.6 ms, which degraded to no effect at all, to 12.5 ms, which holds.

A phone several times slower than this will step the ladder down at 540p, which is what the ladder is for. If that
turns out to be common, the next move is to blur a half-resolution copy and upsample it. The blur is six passes over
the planes and the composite is one, so that saves roughly 4× on the expensive part, for a difference this radius
hides.

## Segmentation

`segmentation::Segmenter` is the seam between finding the person and everything else, for two reasons:

- The pixel work is most of the code and all of the per-frame cost, and none of it should know what produced the mask.
- The runtime is the part most likely to be swapped. A pure-Rust engine is what makes one build hook work on all five
  targets, while a platform-native or accelerated backend may later beat it on some of them. Measuring that is only
  possible if both sit behind the same call.

A segmenter runs on the worker thread, so it may take milliseconds, and it must not panic. An error is a mask that did
not arrive, and the pipeline keeps the previous one. A blank mask would be worse: it would un-blur the background for
a frame.

### The two segmenters

**`onnx::OnnxSegmenter`** is the real one: an ONNX model run by `tract`. `tract` was chosen because it is pure Rust.
The one build hook has to produce this crate for five targets with no toolchain of its own, and a runtime with a C++
core (ONNX Runtime, TensorFlow Lite) would need linking solved separately on each.

The model's shape is **fixed as a named constant**, `INPUT_SIZE`. The input is checked against it at load, so a model
of an unexpected shape is refused when that can be reported, and does not produce a quietly wrong mask on every frame.
An output smaller than the input is an error when a mask is made.

**`segmentation::CentreOvalSegmenter`** marks a circle in the middle of the frame as foreground. It is a real,
deterministic segmenter, and it lets every pixel path in the crate be tested without an inference runtime or a model
file. The tests assert on a shape they chose, so a regression in the pixel work shows up as a wrong picture, not as a
worse mask.

### The model

`models/selfie_segmenter_v1.onnx` is MediaPipe Selfie Segmentation (general), Apache-2.0, about 440 KB,
`include_bytes!`d into the binary. `models/convert.py` rebuilds it from Google's published TensorFlow Lite file and
**verifies the result against that file** on real photographs.

Read [the model's README](../crates/raindrop_video/models/README.md) before touching either. It has the shapes, the
hashes and the provenance, and the conversion has two steps nobody would guess: ONNX only gained `HardSwish` at opset
14, and MediaPipe's fused transpose convolution is a TFLite *custom* op that has to be rewritten as standard ONNX by
hand.

A new model is a **new filename**, with a new `MODEL_FILE` and new `bundled_model` wiring, never an edit in place. The
encryption core's byte formats follow the same rule.

### A build without the model

The model is committed, but a checkout without the file still has to build:

- `build.rs` sets `cfg(bundled_model)` only when it sees the file. `OnnxSegmenter::bundled` does not exist otherwise,
  so nothing tries to `include_bytes!` something missing.
- `onnx::best()` then returns `CentreOvalSegmenter`, so the crate can still composite and every pixel test still runs.
- **The bridge refuses.** `video_effects_create` returns `Unsupported` when `onnx::model_bundled()` is false, and
  `video_effects_capabilities()` reports `available: false`. The client then offers no effect at all, where the
  fallback would show an oval in place of a person. The fallback is for this crate's tests, not for shipping, which is
  why the UI asks the native side and does not branch on the platform.
- `Effects::backend()` says which one is in use, and `the_build_says_which_segmenter_it_has` asserts that it names one
  of the two.
- The four `#[cfg(bundled_model)]` tests are left out, much as the client's E2EE integration tests run only when
  `RAINDROP_TEST_SERVER` names a server.

Those four tests answered the question the model card could not: whether the shapes this crate pins are the shapes the
real file has. They are.

## Tests

`cargo test -p raindrop_video` runs 29 tests in `tests/effects.rs`, four of them only with the segmentation model
present, plus two unit tests in `blur.rs`. The bridge has five of its own, in `c_api.rs` and `api/video.rs`, for the
return codes, a panicking effect and a poisoned handle map.

The tests in `effects.rs` cover:

- the frame boundary: stride padding, odd dimensions, refusals, a row past the picture
- blur: background variance drops, foreground variance does not
- replacement: the right pixels, and the refusals
- switching the effect: the camera and the mask are kept, and turning it off stops segmenting
- the mask: centring, soft edges, smoothing, convergence, a resolution change
- the ladder: each step in order, one slow frame does not trigger it, and `Off` leaves frames alone
- colour round-tripping, and determinism

The two in `blur.rs` cover the only arithmetic in the crate that is clever and not obvious.
`the_reciprocal_divides_exactly` checks the reciprocal multiply against the division it replaces, for eleven radii
from 0 to 1024 and every sum each window can hold. `blocking_the_vertical_pass_changes_nothing` checks the
cache-blocked pass against a plain column-at-a-time one, including widths that leave a short last block.

Two test doubles carry most of it:

- **A hand-wound clock** whose every *read* advances it by a set step. `Effects::process` reads it once at the start
  of a frame and once at the end, so the step is exactly how long that frame appears to have taken. That drives the
  budget to any value with no real waiting.
- **Segmenters that answer in known ways**: all-background, so a composite's effect is visible everywhere, and
  never-finds, for the "no mask yet" path.

## Related

- [Architecture overview](architecture-overview.md)
- [Flutter bridge](flutter-bridge.md): how the client reaches this workspace
- The client's [voice doc](../../RaindropClient/docs/voice.md): the call this is for, and the camera's place in it
