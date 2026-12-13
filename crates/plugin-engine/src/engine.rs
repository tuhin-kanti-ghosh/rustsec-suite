use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{
    WasiCtxBuilder,
    pipe::{MemoryInputPipe, MemoryOutputPipe},
    preview1::{WasiP1Ctx, add_to_linker_sync},
};

use crate::PluginError;

const FUEL: u64 = 10_000_000;
const MEMORY_SIZE_BYTES: usize = 64 * 1024 * 1024;
const STDOUT_CAPACITY: usize = 1024 * 1024;

struct HostState {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
}

/// Runs a WASI command plugin: JSON on stdin, JSON on stdout, transformed
/// headers out. The guest gets no filesystem, network, environment, or
/// arguments; execution is bounded by fuel and a memory limit, and stdout
/// capture is capped. Any trap (including out-of-fuel) is an error the
/// caller surfaces — the host never falls back to untransformed input.
///
/// Execution runs on a dedicated OS thread: wasmtime-wasi's synchronous
/// preview1 implementation blocks on a futures executor internally, which
/// panics when called from within an existing Tokio runtime (the core
/// worker). Spawning here makes the call safe from any calling context.
pub fn run_transform_headers(module_bytes: &[u8], input_json: &str) -> Result<String, PluginError> {
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| run_inner(module_bytes, input_json));
        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(PluginError::Trap("plugin thread panicked".into())),
        }
    })
}

fn run_inner(module_bytes: &[u8], input_json: &str) -> Result<String, PluginError> {
    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config).map_err(|e| PluginError::Engine(e.to_string()))?;
    let module =
        Module::new(&engine, module_bytes).map_err(|e| PluginError::InvalidWasm(e.to_string()))?;

    let stdout = MemoryOutputPipe::new(STDOUT_CAPACITY);
    let stdin = MemoryInputPipe::new(input_json.as_bytes().to_vec());
    let wasi = WasiCtxBuilder::new()
        .stdin(stdin)
        .stdout(stdout.clone())
        .build_p1();
    let limits = StoreLimitsBuilder::new()
        .memory_size(MEMORY_SIZE_BYTES)
        .instances(1)
        .build();
    let mut store = Store::new(&engine, HostState { wasi, limits });
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(FUEL)
        .map_err(|e| PluginError::Engine(e.to_string()))?;

    let mut linker = Linker::new(&engine);
    add_to_linker_sync(&mut linker, |state: &mut HostState| &mut state.wasi)
        .map_err(|e| PluginError::Engine(e.to_string()))?;
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| PluginError::Trap(format!("instantiate: {e}")))?;
    let start = instance
        .get_typed_func::<(), ()>(&mut store, "_start")
        .map_err(|e| PluginError::Trap(format!("missing _start: {e}")))?;
    start
        .call(&mut store, ())
        .map_err(|e| PluginError::Trap(e.to_string()))?;

    let bytes = stdout.contents();
    String::from_utf8(bytes.to_vec())
        .map_err(|e| PluginError::InvalidOutput(format!("stdout is not UTF-8: {e}")))
}
