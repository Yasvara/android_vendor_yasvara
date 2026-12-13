// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! The list compiler for Laras.

use jni::objects::{JClass, JLongArray, JObjectArray, JString};
use jni::sys::{jlong, jlongArray};
use jni::{Env, EnvUnowned, Outcome};
use saring::compile::compile;
use saring::Names;
use std::{fs, ptr};

fn run(
    env: &mut Env,
    inputs: &JObjectArray<JString>,
    output: &JString,
    created: jlong,
) -> Option<Vec<jlong>> {
    let count = inputs.len(env).ok()?;
    let mut texts = Vec::with_capacity(count);
    for i in 0..count {
        let item = inputs.get_element(env, i).ok()?;
        let path = item.try_to_string(env).ok()?;
        texts.push(String::from_utf8_lossy(&fs::read(path).ok()?).into_owned());
    }
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let (blob, stats) = compile(&refs, created as u64);
    let mut out = vec![Names::open(&blob)?.len() as jlong];
    for s in stats {
        out.extend(
            [s.block, s.allow, s.deny, s.third, s.popup, s.cosmetic, s.unsupported]
                .map(jlong::from),
        );
    }
    let path = output.try_to_string(env).ok()?;
    fs::write(path, blob).ok()?;
    Some(out)
}

/// Compiles the list files into one table. Returns the entry count followed by seven counts
/// per input (block, allow, deny, third party, pop-up, cosmetic, unsupported), or null.
#[no_mangle]
pub extern "system" fn Java_org_yasvara_laras_data_saring_SaringNative_compile<'l>(
    mut env: EnvUnowned<'l>,
    _class: JClass<'l>,
    inputs: JObjectArray<'l, JString<'l>>,
    output: JString<'l>,
    created: jlong,
) -> jlongArray {
    match env
        .with_env(|env| -> jni::errors::Result<jlongArray> {
            let Some(out) = run(env, &inputs, &output, created) else {
                return Ok(ptr::null_mut());
            };
            let array = JLongArray::new(env, out.len())?;
            array.set_region(env, 0, &out)?;
            Ok(array.into_raw())
        })
        .into_outcome()
    {
        Outcome::Ok(ptr) => ptr,
        _ => ptr::null_mut(),
    }
}
