use super::{MAX_OUTPUT, Result, TriageError, decode, process::capture, require};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
    process::Command,
    time::Instant,
};

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value> {
    v.get(name)
        .ok_or_else(|| TriageError::new("component_interface"))
}
fn indexed<'a>(wit: &'a Value, table: &str, index: &Value) -> Result<&'a Value> {
    let id = index
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| TriageError::new("component_interface"))?;
    field(wit, table)?
        .get(id)
        .ok_or_else(|| TriageError::new("component_interface"))
}

fn interface<'a>(wit: &'a Value, key: &str, item: &Value) -> Result<(&'a Value, &'a Value)> {
    let id = field(field(item, "interface")?, "id")?;
    require(key == format!("interface-{id}"), "component_interface")?;
    let interface = indexed(wit, "interfaces", id)?;
    let package = indexed(wit, "packages", field(interface, "package")?)?;
    Ok((interface, field(package, "name")?))
}

fn admitted(wit: &Value) -> Result<()> {
    let worlds = field(wit, "worlds")?
        .as_array()
        .ok_or_else(|| TriageError::new("component_interface"))?;
    let [world] = worlds.as_slice() else {
        return Err(TriageError::new("wasi_03_required"));
    };
    let exports = field(world, "exports")?
        .as_object()
        .ok_or_else(|| TriageError::new("component_interface"))?;
    require(exports.len() == 1, "wasi_03_required")?;
    let (key, item) = exports
        .iter()
        .next()
        .ok_or_else(|| TriageError::new("component_interface"))?;
    let (export, package) = interface(wit, key, item)?;
    require(
        package == "wasi:cli@0.3.0"
            && field(export, "name")? == "run"
            && field(export, "types")?
                .as_object()
                .is_some_and(|o| o.is_empty())
            && field(export, "functions")?
                .as_object()
                .is_some_and(|o| o.len() == 1 && o.contains_key("run")),
        "wasi_03_required",
    )?;
    let function = &export["functions"]["run"];
    require(
        field(function, "kind")? == "async-freestanding"
            && field(function, "params")?
                .as_array()
                .is_some_and(|v| v.is_empty())
            && field(indexed(wit, "types", field(function, "result")?)?, "kind")?
                == &json!({"result":{"ok":null,"err":null}}),
        "wasi_03_required",
    )?;
    for (key, item) in field(world, "imports")?
        .as_object()
        .ok_or_else(|| TriageError::new("component_interface"))?
    {
        let (_, package) = interface(wit, key, item)?;
        require(
            matches!(
                package.as_str(),
                Some(
                    "wasi:cli@0.3.0"
                        | "wasi:clocks@0.3.0"
                        | "wasi:filesystem@0.3.0"
                        | "wasi:random@0.3.0"
                        | "wasi:sockets@0.3.0"
                )
            ),
            "component_import",
        )?;
    }
    Ok(())
}

pub(super) fn inspect(
    inspector: &Path,
    component: &Path,
    dir: &Path,
    deadline: Instant,
) -> Result<()> {
    let io = |e| TriageError::caused("scratch_unavailable", e);
    let mut header = Vec::new();
    File::open(component)
        .map_err(io)?
        .take(8)
        .read_to_end(&mut header)
        .map_err(io)?;
    require(header == b"\0asm\x0d\0\x01\0", "component_required")?;
    let mut inspect = Command::new(inspector);
    inspect.args(["component", "wit", "--json"]).arg(component);
    let wit = capture(inspect, &[], dir, deadline, MAX_OUTPUT)?;
    admitted(&decode(&wit, MAX_OUTPUT)?)?;
    // WIT extraction can omit binary imports, and also accepts type-only packages.
    // Targets checks the actual component against its admitted world.
    let mut extract = Command::new(inspector);
    extract.args(["component", "wit"]).arg(component);
    let text = capture(extract, &[], dir, deadline, MAX_OUTPUT)?;
    let world = dir.join("admitted.wit");
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&world)
        .map_err(io)?
        .write_all(&text)
        .map_err(io)?;
    let mut targets = Command::new(inspector);
    targets
        .args(["component", "targets"])
        .arg(world)
        .arg(component);
    match capture(targets, &[], dir, deadline, MAX_OUTPUT) {
        Ok(_) => Ok(()),
        Err(e) if e.code() == "runtime_failed" => {
            Err(TriageError::caused("component_interface", e))
        }
        Err(e) => Err(e),
    }
}
