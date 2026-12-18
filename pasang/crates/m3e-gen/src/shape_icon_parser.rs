//! Pure Rust (`std`-only) parsers for AndroidX Material 3 Expressive shapes
//! (`MaterialShapes.kt`) and vector icons (Kotlin `ImageVector.Builder` and
//! Android VectorDrawable `.xml` / SVG `pathData`).

use std::collections::HashMap;
use std::f32::consts::PI;

// ============================================================================
// Public Types — Shapes
// ============================================================================

/// A polygon vertex with optional corner rounding parameters matching
/// AndroidX `PointNRound(Offset(x, y), CornerRounding(radius, smoothing))`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShapeVertex {
    pub x: f32,
    pub y: f32,
    pub radius: f32,
    pub smoothing: f32,
}

/// Geometry representation of a parsed Material 3 Expressive shape.
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedShapeKind {
    CustomVertices(Vec<ShapeVertex>),
    Circle {
        num_vertices: u32,
    },
    Rectangle {
        width: f32,
        height: f32,
        rounding: f32,
    },
    Star {
        num_vertices_per_radius: u32,
        inner_radius: f32,
        rounding: f32,
        inner_rounding: Option<f32>,
    },
    Pill,
}

/// A parsed Material 3 Expressive shape definition.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedShape {
    pub name: String,
    pub kind: ParsedShapeKind,
    pub rotation_deg: f32,
}

// ============================================================================
// Public Types — Icons / Paths
// ============================================================================

/// Normalized absolute path command.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathCmd {
    MoveTo(f32, f32),
    LineTo(f32, f32),
    QuadTo(f32, f32, f32, f32),
    CubicTo(f32, f32, f32, f32, f32, f32),
    Close,
}

/// A parsed vector icon with viewport dimensions and normalized path commands.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedIcon {
    pub name: String,
    pub viewport_w: f32,
    pub viewport_h: f32,
    pub cmds: Vec<PathCmd>,
}

// ============================================================================
// MaterialShapes.kt Parser
// ============================================================================

#[derive(Debug, Clone, Copy, Default)]
struct Rounding {
    radius: f32,
    smoothing: f32,
}

#[derive(Debug, Clone, Copy)]
struct MatrixTransform {
    rotate_deg: f32,
    scale_x: f32,
    scale_y: f32,
}

impl Default for MatrixTransform {
    fn default() -> Self {
        Self {
            rotate_deg: 0.0,
            scale_x: 1.0,
            scale_y: 1.0,
        }
    }
}

/// Extracts all Material 3 Expressive shape definitions from upstream AndroidX
/// `MaterialShapes.kt`.
pub fn parse_material_shapes(src: &str) -> Vec<ParsedShape> {
    let clean = strip_kotlin_comments(src);

    // 1. Collect CornerRounding constants (e.g. `private val cornerRound15 = CornerRounding(radius = .15f)`).
    let roundings = parse_rounding_constants(&clean);

    // 2. Collect Matrix constants (e.g. `private val rotateNeg45 = Matrix().apply { rotateZ(-45f) }`).
    let matrices = parse_matrix_constants(&clean);

    // 3. Collect public val -> internal fun mappings in declaration order:
    //    `public val Cookie4Sided: RoundedPolygon\n get() = _cookie4Sided ?: cookie4().normalized()...`
    let prop_mappings = parse_public_val_mappings(&clean);

    // 4. Collect all `internal fun <name>(...): RoundedPolygon { ... }` bodies.
    let fn_defs = parse_shape_functions(&clean);

    let mut result = Vec::new();

    if !prop_mappings.is_empty() {
        for (prop_name, fn_name) in &prop_mappings {
            if let Some((params, body)) = fn_defs.get(fn_name.as_str()) {
                if let Some(shape) = parse_shape_body(prop_name, params, body, &roundings, &matrices)
                {
                    result.push(shape);
                }
            }
        }
    } else {
        // Fallback when given a snippet with only `internal fun` definitions.
        let ordered_fns = parse_shape_functions_ordered(&clean);
        for (fn_name, params, body) in ordered_fns {
            let prop_name = to_pascal_case(&fn_name);
            if let Some(shape) = parse_shape_body(&prop_name, &params, &body, &roundings, &matrices)
            {
                result.push(shape);
            }
        }
    }

    result
}

fn strip_kotlin_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        if in_string {
            if bytes[i] == b'\\' && i + 1 < len {
                out.push(bytes[i] as char);
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_string = false;
            }
            out.push(bytes[i] as char);
            i += 1;
        } else if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(len);
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn parse_rounding_constants(src: &str) -> HashMap<String, Rounding> {
    let mut map = HashMap::new();
    let mut pos = 0;
    while let Some(idx) = src[pos..].find("val ") {
        let start = pos + idx + 4;
        let rest = &src[start..];
        let name_end = rest
            .find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        let after_name = rest[name_end..].trim_start();
        if let Some(after_eq) = after_name.strip_prefix('=') {
            let rhs = after_eq.trim_start();
            if let Some(after_ctor) = rhs.strip_prefix("CornerRounding") {
                if let Some((args, _)) = extract_paren_group(after_ctor.trim_start()) {
                    if let Some(r) = parse_corner_rounding_args(args) {
                        map.insert(name.to_string(), r);
                    }
                }
            }
        }
        pos = start + name_end;
    }
    map
}

fn parse_matrix_constants(src: &str) -> HashMap<String, MatrixTransform> {
    let mut map = HashMap::new();
    let mut pos = 0;
    while let Some(idx) = src[pos..].find("val ") {
        let start = pos + idx + 4;
        let rest = &src[start..];
        let name_end = rest
            .find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        let after_name = rest[name_end..].trim_start();
        if let Some(after_eq) = after_name.strip_prefix('=') {
            let rhs = after_eq.trim_start();
            if rhs.starts_with("Matrix()") {
                if let Some(m) = parse_matrix_expr(rhs) {
                    map.insert(name.to_string(), m);
                }
            }
        }
        pos = start + name_end;
    }
    map
}

fn parse_matrix_expr(expr: &str) -> Option<MatrixTransform> {
    let mut m = MatrixTransform::default();
    let apply_idx = expr.find("apply")?;
    let after_apply = expr[apply_idx + 5..].trim_start();
    let (block, _) = extract_brace_group(after_apply)?;

    if let Some(r_idx) = block.find("rotateZ") {
        if let Some((args, _)) = extract_paren_group(block[r_idx + 7..].trim_start()) {
            let parts = split_top_level_args(args);
            if let Some(first) = parts.first() {
                if let Some(deg) = parse_kt_float(strip_named_arg(first)) {
                    m.rotate_deg += deg;
                }
            }
        }
    }
    if let Some(s_idx) = block.find("scale") {
        if let Some((args, _)) = extract_paren_group(block[s_idx + 5..].trim_start()) {
            let parts = split_top_level_args(args);
            let mut sx = 1.0f32;
            let mut sy = 1.0f32;
            for (idx, part) in parts.iter().enumerate() {
                if let Some((k, v)) = split_named_arg(part) {
                    if let Some(val) = parse_kt_float(v) {
                        match k {
                            "x" => sx = val,
                            "y" => sy = val,
                            _ => {}
                        }
                    }
                } else if let Some(val) = parse_kt_float(part) {
                    if idx == 0 {
                        sx = val;
                    } else if idx == 1 {
                        sy = val;
                    }
                }
            }
            m.scale_x *= sx;
            m.scale_y *= sy;
        }
    }
    Some(m)
}

fn parse_public_val_mappings(src: &str) -> Vec<(String, String)> {
    let mut mappings = Vec::new();
    let mut pos = 0;
    while let Some(idx) = src[pos..].find("public val ") {
        let start = pos + idx + "public val ".len();
        let rest = &src[start..];
        let name_end = rest
            .find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let prop_name = &rest[..name_end];
        let after_name = rest[name_end..].trim_start();
        if let Some(after_colon) = after_name.strip_prefix(':') {
            let after_type = after_colon.trim_start();
            if let Some(after_rp) = after_type.strip_prefix("RoundedPolygon") {
                // Look for `get() = ... ?: <fnName>()`
                let search_window = &after_rp[..after_rp.len().min(200)];
                if let Some(elvis) = search_window.find("?:") {
                    let call_part = search_window[elvis + 2..].trim_start();
                    let fn_end = call_part
                        .find(|c: char| !c.is_alphanumeric() && c != '_')
                        .unwrap_or(call_part.len());
                    let fn_name = &call_part[..fn_end];
                    if !fn_name.is_empty() && call_part[fn_end..].trim_start().starts_with('(') {
                        mappings.push((prop_name.to_string(), fn_name.to_string()));
                    }
                }
            }
        }
        pos = start + name_end;
    }
    mappings
}

fn parse_shape_functions(src: &str) -> HashMap<String, (String, String)> {
    parse_shape_functions_ordered(src)
        .into_iter()
        .map(|(name, params, body)| (name, (params, body)))
        .collect()
}

fn parse_shape_functions_ordered(src: &str) -> Vec<(String, String, String)> {
    let mut fns = Vec::new();
    let mut pos = 0;
    while let Some(idx) = src[pos..].find("fun ") {
        let abs_idx = pos + idx;
        // Skip `private fun` helpers like `customPolygon` and `doRepeat`.
        let line_start = src[..abs_idx].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let prefix = src[line_start..abs_idx].trim();
        let start = abs_idx + 4;
        let rest = &src[start..];

        let name_end = rest
            .find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let fn_name = &rest[..name_end];
        if fn_name.is_empty() || prefix.contains("private") {
            pos = start + name_end;
            continue;
        }

        let after_name = rest[name_end..].trim_start();
        if let Some((params, after_params)) = extract_paren_group(after_name) {
            let after_params = after_params.trim_start();
            if let Some(after_colon) = after_params.strip_prefix(':') {
                let after_ret = after_colon.trim_start();
                if let Some(after_rp) = after_ret.strip_prefix("RoundedPolygon") {
                    let after_rp = after_rp.trim_start();
                    if let Some((body, _)) = extract_brace_group(after_rp) {
                        fns.push((fn_name.to_string(), params.to_string(), body.to_string()));
                    }
                }
            }
        }
        pos = start + name_end;
    }
    fns
}

fn parse_shape_body(
    name: &str,
    params: &str,
    body: &str,
    global_roundings: &HashMap<String, Rounding>,
    global_matrices: &HashMap<String, MatrixTransform>,
) -> Option<ParsedShape> {
    // Parse local `val` constants (e.g. `val m = Matrix().apply { scale(1f, 0.64f) }`).
    let mut local_matrices = global_matrices.clone();
    for (k, v) in parse_matrix_constants(body) {
        local_matrices.insert(k, v);
    }
    let mut local_roundings = global_roundings.clone();
    for (k, v) in parse_rounding_constants(body) {
        local_roundings.insert(k, v);
    }

    // Parse default parameter values (e.g. `numVertices: Int = 10`).
    let default_params = parse_default_int_params(params);

    // Extract chained `.transformed(...)` calls.
    let transforms = parse_transformed_calls(body, &local_matrices);
    let mut total_rotation_deg = 0.0f32;
    let mut total_scale_x = 1.0f32;
    let mut total_scale_y = 1.0f32;
    for t in &transforms {
        total_rotation_deg += t.rotate_deg;
        total_scale_x *= t.scale_x;
        total_scale_y *= t.scale_y;
    }
    let has_scale = (total_scale_x - 1.0).abs() > 1e-6 || (total_scale_y - 1.0).abs() > 1e-6;

    // 1. `customPolygon(...)`
    if let Some(idx) = body.find("customPolygon") {
        if let Some((args, _)) = extract_paren_group(body[idx + "customPolygon".len()..].trim_start())
        {
            let mut vertices = parse_custom_polygon(args, &local_roundings)?;
            if has_scale {
                for v in &mut vertices {
                    v.x *= total_scale_x;
                    v.y *= total_scale_y;
                }
            }
            return Some(ParsedShape {
                name: name.to_string(),
                kind: ParsedShapeKind::CustomVertices(vertices),
                rotation_deg: total_rotation_deg,
            });
        }
    }

    // 2. `RoundedPolygon.circle(...)`
    if let Some(idx) = body.find("RoundedPolygon.circle") {
        let after = body[idx + "RoundedPolygon.circle".len()..].trim_start();
        let (args, _) = extract_paren_group(after)?;
        let num_vertices = parse_circle_num_vertices(args, &default_params);
        if has_scale {
            // E.g. `Oval`: scaled circle cannot be represented as a uniform `Circle`,
            // so materialize the scaled polygon vertices while preserving rotation.
            let mut vertices = regular_polygon_vertices(num_vertices, Rounding::default(), None);
            for v in &mut vertices {
                v.x *= total_scale_x;
                v.y *= total_scale_y;
            }
            return Some(ParsedShape {
                name: name.to_string(),
                kind: ParsedShapeKind::CustomVertices(vertices),
                rotation_deg: total_rotation_deg,
            });
        }
        return Some(ParsedShape {
            name: name.to_string(),
            kind: ParsedShapeKind::Circle { num_vertices },
            rotation_deg: total_rotation_deg,
        });
    }

    // 3. `RoundedPolygon.rectangle(...)`
    if let Some(idx) = body.find("RoundedPolygon.rectangle") {
        let after = body[idx + "RoundedPolygon.rectangle".len()..].trim_start();
        let (args, _) = extract_paren_group(after)?;
        let mut kind = parse_rectangle_args(args, &local_roundings);
        if has_scale {
            if let ParsedShapeKind::CustomVertices(ref mut verts) = kind {
                for v in verts {
                    v.x *= total_scale_x;
                    v.y *= total_scale_y;
                }
            } else if let ParsedShapeKind::Rectangle {
                ref mut width,
                ref mut height,
                ..
            } = kind
            {
                *width *= total_scale_x;
                *height *= total_scale_y;
            }
        }
        return Some(ParsedShape {
            name: name.to_string(),
            kind,
            rotation_deg: total_rotation_deg,
        });
    }

    // 4. `RoundedPolygon.star(...)`
    if let Some(idx) = body.find("RoundedPolygon.star") {
        let after = body[idx + "RoundedPolygon.star".len()..].trim_start();
        let (args, _) = extract_paren_group(after)?;
        let kind = parse_star_args(args, &local_roundings)?;
        return Some(ParsedShape {
            name: name.to_string(),
            kind,
            rotation_deg: total_rotation_deg,
        });
    }

    // 5. `RoundedPolygon.pill(...)`
    if body.contains("RoundedPolygon.pill") {
        return Some(ParsedShape {
            name: name.to_string(),
            kind: ParsedShapeKind::Pill,
            rotation_deg: total_rotation_deg,
        });
    }

    // 6. `RoundedPolygon(numVertices = ..., rounding = ..., perVertexRounding = ...)`
    if let Some(idx) = body.find("RoundedPolygon") {
        let after = body[idx + "RoundedPolygon".len()..].trim_start();
        if let Some((args, _)) = extract_paren_group(after) {
            let mut vertices = parse_regular_polygon_args(args, &local_roundings)?;
            if has_scale {
                for v in &mut vertices {
                    v.x *= total_scale_x;
                    v.y *= total_scale_y;
                }
            }
            return Some(ParsedShape {
                name: name.to_string(),
                kind: ParsedShapeKind::CustomVertices(vertices),
                rotation_deg: total_rotation_deg,
            });
        }
    }

    None
}

fn parse_transformed_calls(
    body: &str,
    matrices: &HashMap<String, MatrixTransform>,
) -> Vec<MatrixTransform> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(idx) = body[pos..].find(".transformed") {
        let start = pos + idx + ".transformed".len();
        let rest = body[start..].trim_start();
        if let Some((arg, _)) = extract_paren_group(rest) {
            let arg_trimmed = arg.trim();
            if let Some(m) = matrices.get(arg_trimmed) {
                out.push(*m);
            } else if arg_trimmed.contains("Matrix()") {
                if let Some(m) = parse_matrix_expr(arg_trimmed) {
                    out.push(m);
                }
            }
        }
        pos = start;
    }
    out
}

fn parse_default_int_params(params: &str) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    for part in split_top_level_args(params) {
        if let Some(eq_idx) = part.find('=') {
            let left = part[..eq_idx].trim();
            let right = part[eq_idx + 1..].trim();
            let name = left.split(':').next().unwrap_or("").trim();
            if let Ok(val) = right.parse::<u32>() {
                map.insert(name.to_string(), val);
            }
        }
    }
    map
}

fn parse_circle_num_vertices(args: &str, default_params: &HashMap<String, u32>) -> u32 {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return 8; // AndroidX `RoundedPolygon.circle` default
    }
    for part in split_top_level_args(trimmed) {
        let val_str = if let Some((k, v)) = split_named_arg(part) {
            if k != "numVertices" {
                continue;
            }
            v
        } else {
            part.trim()
        };
        if let Ok(n) = val_str.parse::<u32>() {
            return n;
        }
        if let Some(&n) = default_params.get(val_str) {
            return n;
        }
    }
    8
}

fn parse_rectangle_args(args: &str, roundings: &HashMap<String, Rounding>) -> ParsedShapeKind {
    let mut width = 2.0f32;
    let mut height = 2.0f32;
    let mut uniform_rounding = Rounding::default();
    let mut per_vertex: Option<Vec<Rounding>> = None;

    for (idx, part) in split_top_level_args(args).iter().enumerate() {
        if let Some((k, v)) = split_named_arg(part) {
            match k {
                "width" => {
                    if let Some(w) = parse_kt_float(v) {
                        width = w;
                    }
                }
                "height" => {
                    if let Some(h) = parse_kt_float(v) {
                        height = h;
                    }
                }
                "rounding" => {
                    if let Some(r) = resolve_rounding(v, roundings) {
                        uniform_rounding = r;
                    }
                }
                "perVertexRounding" => {
                    per_vertex = parse_rounding_list(v, roundings);
                }
                _ => {}
            }
        } else {
            match idx {
                0 => {
                    if let Some(w) = parse_kt_float(part) {
                        width = w;
                    }
                }
                1 => {
                    if let Some(h) = parse_kt_float(part) {
                        height = h;
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(pvr) = per_vertex {
        // AndroidX `RoundedPolygon.rectangle` vertex order around origin:
        // (+w/2, +h/2), (-w/2, +h/2), (-w/2, -h/2), (+w/2, -h/2)
        let hw = width * 0.5;
        let hh = height * 0.5;
        let coords = [(hw, hh), (-hw, hh), (-hw, -hh), (hw, -hh)];
        let verts = coords
            .iter()
            .enumerate()
            .map(|(i, &(x, y))| {
                let r = pvr.get(i).copied().unwrap_or(uniform_rounding);
                ShapeVertex {
                    x,
                    y,
                    radius: r.radius,
                    smoothing: r.smoothing,
                }
            })
            .collect();
        ParsedShapeKind::CustomVertices(verts)
    } else {
        ParsedShapeKind::Rectangle {
            width,
            height,
            rounding: uniform_rounding.radius,
        }
    }
}

fn parse_star_args(args: &str, roundings: &HashMap<String, Rounding>) -> Option<ParsedShapeKind> {
    let mut num_vertices_per_radius: Option<u32> = None;
    let mut inner_radius = 0.5f32;
    let mut rounding = 0.0f32;
    let mut inner_rounding: Option<f32> = None;

    for (idx, part) in split_top_level_args(args).iter().enumerate() {
        if let Some((k, v)) = split_named_arg(part) {
            match k {
                "numVerticesPerRadius" => {
                    num_vertices_per_radius = v.parse::<u32>().ok();
                }
                "innerRadius" => {
                    if let Some(r) = parse_kt_float(v) {
                        inner_radius = r;
                    }
                }
                "rounding" => {
                    if let Some(r) = resolve_rounding(v, roundings) {
                        rounding = r.radius;
                    }
                }
                "innerRounding" => {
                    if let Some(r) = resolve_rounding(v, roundings) {
                        inner_rounding = Some(r.radius);
                    }
                }
                _ => {}
            }
        } else if idx == 0 {
            num_vertices_per_radius = part.trim().parse::<u32>().ok();
        }
    }

    Some(ParsedShapeKind::Star {
        num_vertices_per_radius: num_vertices_per_radius?,
        inner_radius,
        rounding,
        inner_rounding,
    })
}

fn parse_regular_polygon_args(
    args: &str,
    roundings: &HashMap<String, Rounding>,
) -> Option<Vec<ShapeVertex>> {
    let mut num_vertices: Option<u32> = None;
    let mut uniform_rounding = Rounding::default();
    let mut per_vertex: Option<Vec<Rounding>> = None;

    for (idx, part) in split_top_level_args(args).iter().enumerate() {
        if let Some((k, v)) = split_named_arg(part) {
            match k {
                "numVertices" => {
                    num_vertices = v.parse::<u32>().ok();
                }
                "rounding" => {
                    if let Some(r) = resolve_rounding(v, roundings) {
                        uniform_rounding = r;
                    }
                }
                "perVertexRounding" => {
                    per_vertex = parse_rounding_list(v, roundings);
                }
                _ => {}
            }
        } else if idx == 0 {
            num_vertices = part.trim().parse::<u32>().ok();
        }
    }

    let n = num_vertices?;
    Some(regular_polygon_vertices(
        n,
        uniform_rounding,
        per_vertex.as_deref(),
    ))
}

fn regular_polygon_vertices(
    num_vertices: u32,
    uniform_rounding: Rounding,
    per_vertex: Option<&[Rounding]>,
) -> Vec<ShapeVertex> {
    let n = num_vertices.max(3) as usize;
    let mut verts = Vec::with_capacity(n);
    for i in 0..n {
        let angle = 2.0 * PI * (i as f32) / (n as f32);
        let r = per_vertex
            .and_then(|list| list.get(i).copied())
            .unwrap_or(uniform_rounding);
        verts.push(ShapeVertex {
            x: angle.cos(),
            y: angle.sin(),
            radius: r.radius,
            smoothing: r.smoothing,
        });
    }
    verts
}

fn parse_custom_polygon(
    args: &str,
    roundings: &HashMap<String, Rounding>,
) -> Option<Vec<ShapeVertex>> {
    let parts = split_top_level_args(args);
    let mut points: Vec<ShapeVertex> = Vec::new();
    let mut reps: usize = 1;
    let mut center_x = 0.5f32;
    let mut center_y = 0.5f32;
    let mut mirroring = false;

    for (idx, part) in parts.iter().enumerate() {
        if let Some((k, v)) = split_named_arg(part) {
            match k {
                "pnr" => {
                    points = parse_point_n_round_list(v, roundings);
                }
                "reps" => {
                    if let Ok(r) = v.parse::<usize>() {
                        reps = r;
                    }
                }
                "center" => {
                    if let Some((cx, cy)) = parse_offset(v) {
                        center_x = cx;
                        center_y = cy;
                    }
                }
                "mirroring" => {
                    mirroring = v == "true";
                }
                _ => {}
            }
        } else {
            match idx {
                0 => points = parse_point_n_round_list(part, roundings),
                1 => {
                    if let Ok(r) = part.trim().parse::<usize>() {
                        reps = r;
                    }
                }
                2 => {
                    if let Some((cx, cy)) = parse_offset(part) {
                        center_x = cx;
                        center_y = cy;
                    }
                }
                3 => {
                    mirroring = part.trim() == "true";
                }
                _ => {}
            }
        }
    }

    if points.is_empty() {
        return None;
    }

    Some(do_repeat(&points, reps, center_x, center_y, mirroring))
}

/// Exact port of AndroidX `MaterialShapes.doRepeat`.
fn do_repeat(
    points: &[ShapeVertex],
    reps: usize,
    center_x: f32,
    center_y: f32,
    mirroring: bool,
) -> Vec<ShapeVertex> {
    if reps == 0 || points.is_empty() {
        return Vec::new();
    }
    if mirroring {
        let angles: Vec<f32> = points
            .iter()
            .map(|p| (p.y - center_y).atan2(p.x - center_x) * 180.0 / PI)
            .collect();
        let distances: Vec<f32> = points
            .iter()
            .map(|p| {
                let dx = p.x - center_x;
                let dy = p.y - center_y;
                (dx * dx + dy * dy).sqrt()
            })
            .collect();
        let actual_reps = reps * 2;
        let section_angle = 360.0 / (actual_reps as f32);
        let mut out = Vec::with_capacity(points.len() * actual_reps);
        let last_index = points.len() - 1;

        for it in 0..actual_reps {
            for index in 0..points.len() {
                let i = if it % 2 == 0 {
                    index
                } else {
                    last_index - index
                };
                if i > 0 || it % 2 == 0 {
                    let deg = section_angle * (it as f32)
                        + if it % 2 == 0 {
                            angles[i]
                        } else {
                            section_angle - angles[i] + 2.0 * angles[0]
                        };
                    let rad = deg / 360.0 * 2.0 * PI;
                    let fx = rad.cos() * distances[i] + center_x;
                    let fy = rad.sin() * distances[i] + center_y;
                    out.push(ShapeVertex {
                        x: fx,
                        y: fy,
                        radius: points[i].radius,
                        smoothing: points[i].smoothing,
                    });
                }
            }
        }
        out
    } else {
        let np = points.len();
        let mut out = Vec::with_capacity(np * reps);
        for it in 0..(np * reps) {
            let src = points[it % np];
            let deg = ((it / np) as f32) * 360.0 / (reps as f32);
            let rad = deg / 360.0 * 2.0 * PI;
            let dx = src.x - center_x;
            let dy = src.y - center_y;
            let rx = dx * rad.cos() - dy * rad.sin() + center_x;
            let ry = dx * rad.sin() + dy * rad.cos() + center_y;
            out.push(ShapeVertex {
                x: rx,
                y: ry,
                radius: src.radius,
                smoothing: src.smoothing,
            });
        }
        out
    }
}

fn parse_point_n_round_list(
    expr: &str,
    roundings: &HashMap<String, Rounding>,
) -> Vec<ShapeVertex> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(idx) = expr[pos..].find("PointNRound") {
        let start = pos + idx + "PointNRound".len();
        let rest = expr[start..].trim_start();
        if let Some((args, _)) = extract_paren_group(rest) {
            let parts = split_top_level_args(args);
            let mut offset: Option<(f32, f32)> = None;
            let mut rounding = Rounding::default();
            for (i, part) in parts.iter().enumerate() {
                if let Some((k, v)) = split_named_arg(part) {
                    match k {
                        "o" => offset = parse_offset(v),
                        "r" => {
                            if let Some(r) = resolve_rounding(v, roundings) {
                                rounding = r;
                            }
                        }
                        _ => {}
                    }
                } else if i == 0 {
                    offset = parse_offset(part);
                } else if i == 1 {
                    if let Some(r) = resolve_rounding(part, roundings) {
                        rounding = r;
                    }
                }
            }
            if let Some((x, y)) = offset {
                out.push(ShapeVertex {
                    x,
                    y,
                    radius: rounding.radius,
                    smoothing: rounding.smoothing,
                });
            }
        }
        pos = start;
    }
    out
}

fn parse_offset(expr: &str) -> Option<(f32, f32)> {
    let idx = expr.find("Offset")?;
    let (args, _) = extract_paren_group(expr[idx + "Offset".len()..].trim_start())?;
    let parts = split_top_level_args(args);
    if parts.len() < 2 {
        return None;
    }
    let x = parse_kt_float(strip_named_arg(parts[0]))?;
    let y = parse_kt_float(strip_named_arg(parts[1]))?;
    Some((x, y))
}

fn parse_rounding_list(
    expr: &str,
    roundings: &HashMap<String, Rounding>,
) -> Option<Vec<Rounding>> {
    let idx = expr.find("listOf")?;
    let (args, _) = extract_paren_group(expr[idx + "listOf".len()..].trim_start())?;
    let mut out = Vec::new();
    for part in split_top_level_args(args) {
        if let Some(r) = resolve_rounding(part, roundings) {
            out.push(r);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn resolve_rounding(expr: &str, roundings: &HashMap<String, Rounding>) -> Option<Rounding> {
    let t = expr.trim();
    if t == "CornerRounding.Unrounded" {
        return Some(Rounding::default());
    }
    if let Some(&r) = roundings.get(t) {
        return Some(r);
    }
    if let Some(after) = t.strip_prefix("CornerRounding") {
        if let Some((args, _)) = extract_paren_group(after.trim_start()) {
            return parse_corner_rounding_args(args);
        }
    }
    None
}

fn parse_corner_rounding_args(args: &str) -> Option<Rounding> {
    let mut radius = 0.0f32;
    let mut smoothing = 0.0f32;
    for (idx, part) in split_top_level_args(args).iter().enumerate() {
        if let Some((k, v)) = split_named_arg(part) {
            match k {
                "radius" => radius = parse_kt_float(v)?,
                "smoothing" => smoothing = parse_kt_float(v)?,
                _ => {}
            }
        } else if idx == 0 {
            radius = parse_kt_float(part)?;
        } else if idx == 1 {
            smoothing = parse_kt_float(part)?;
        }
    }
    Some(Rounding { radius, smoothing })
}

fn parse_kt_float(s: &str) -> Option<f32> {
    let t = s.trim().trim_end_matches(['f', 'F', 'd', 'D']);
    if t.is_empty() {
        return None;
    }
    t.parse::<f32>().ok()
}

fn strip_named_arg(s: &str) -> &str {
    if let Some((_, v)) = split_named_arg(s) {
        v
    } else {
        s.trim()
    }
}

fn split_named_arg(s: &str) -> Option<(&str, &str)> {
    let t = s.trim();
    let eq = t.find('=')?;
    let key = t[..eq].trim();
    // Ensure key is a plain identifier (not inside parentheses).
    if !key.is_empty() && key.chars().all(|c| c.is_alphanumeric() || c == '_') {
        Some((key, t[eq + 1..].trim()))
    } else {
        None
    }
}

fn extract_paren_group(s: &str) -> Option<(&str, &str)> {
    extract_delimited_group(s, b'(', b')')
}

fn extract_brace_group(s: &str) -> Option<(&str, &str)> {
    extract_delimited_group(s, b'{', b'}')
}

fn extract_delimited_group(s: &str, open: u8, close: u8) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
        } else if b == b'"' {
            in_string = true;
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some((&s[1..i], &s[i + 1..]));
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_args(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth_paren = 0usize;
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_string = false;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'(' => depth_paren += 1,
                b')' => depth_paren = depth_paren.saturating_sub(1),
                b'{' => depth_brace += 1,
                b'}' => depth_brace = depth_brace.saturating_sub(1),
                b'[' => depth_bracket += 1,
                b']' => depth_bracket = depth_bracket.saturating_sub(1),
                b',' if depth_paren == 0 && depth_brace == 0 && depth_bracket == 0 => {
                    let piece = s[start..i].trim();
                    if !piece.is_empty() {
                        parts.push(piece);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn to_pascal_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
    }
}

// ============================================================================
// SVG / Android VectorDrawable PathData Parser
// ============================================================================

/// Parses an SVG / Android `android:pathData` string into normalized absolute
/// [`PathCmd`]s (`MoveTo`, `LineTo`, `QuadTo`, `CubicTo`, `Close`).
///
/// Supports `M/m`, `L/l`, `H/h`, `V/v`, `C/c`, `S/s`, `Q/q`, `T/t`, `A/a`, and `Z/z`.
pub fn parse_svg_path_data(d: &str) -> Vec<PathCmd> {
    let mut cmds = Vec::new();
    let bytes = d.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    let mut cur_x = 0.0f32;
    let mut cur_y = 0.0f32;
    let mut start_x = 0.0f32;
    let mut start_y = 0.0f32;
    let mut last_cubic_ctrl: Option<(f32, f32)> = None;
    let mut last_quad_ctrl: Option<(f32, f32)> = None;
    let mut current_cmd: Option<u8> = None;

    while i < len {
        skip_svg_ws_and_commas(bytes, &mut i);
        if i >= len {
            break;
        }

        let b = bytes[i];
        if b.is_ascii_alphabetic() {
            current_cmd = Some(b);
            i += 1;
        } else if current_cmd.is_none() {
            // Unexpected character before any command; advance to avoid infinite loop.
            i += 1;
            continue;
        }

        let cmd = match current_cmd {
            Some(c) => c,
            None => break,
        };

        match cmd {
            b'Z' | b'z' => {
                cmds.push(PathCmd::Close);
                cur_x = start_x;
                cur_y = start_y;
                last_cubic_ctrl = None;
                last_quad_ctrl = None;
                current_cmd = None;
            }
            b'M' | b'm' => {
                let rel = cmd == b'm';
                let (Some(x), Some(y)) = (parse_svg_number(d, &mut i), parse_svg_number(d, &mut i))
                else {
                    break;
                };
                let (nx, ny) = if rel { (cur_x + x, cur_y + y) } else { (x, y) };
                cmds.push(PathCmd::MoveTo(nx, ny));
                cur_x = nx;
                cur_y = ny;
                start_x = nx;
                start_y = ny;
                last_cubic_ctrl = None;
                last_quad_ctrl = None;
                // Per SVG spec, subsequent coordinate pairs are treated as implicit L/l.
                current_cmd = Some(if rel { b'l' } else { b'L' });
            }
            b'L' | b'l' => {
                let rel = cmd == b'l';
                let (Some(x), Some(y)) = (parse_svg_number(d, &mut i), parse_svg_number(d, &mut i))
                else {
                    break;
                };
                let (nx, ny) = if rel { (cur_x + x, cur_y + y) } else { (x, y) };
                cmds.push(PathCmd::LineTo(nx, ny));
                cur_x = nx;
                cur_y = ny;
                last_cubic_ctrl = None;
                last_quad_ctrl = None;
            }
            b'H' | b'h' => {
                let rel = cmd == b'h';
                let Some(x) = parse_svg_number(d, &mut i) else {
                    break;
                };
                let nx = if rel { cur_x + x } else { x };
                cmds.push(PathCmd::LineTo(nx, cur_y));
                cur_x = nx;
                last_cubic_ctrl = None;
                last_quad_ctrl = None;
            }
            b'V' | b'v' => {
                let rel = cmd == b'v';
                let Some(y) = parse_svg_number(d, &mut i) else {
                    break;
                };
                let ny = if rel { cur_y + y } else { y };
                cmds.push(PathCmd::LineTo(cur_x, ny));
                cur_y = ny;
                last_cubic_ctrl = None;
                last_quad_ctrl = None;
            }
            b'C' | b'c' => {
                let rel = cmd == b'c';
                let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x3), Some(y3)) = (
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                ) else {
                    break;
                };
                let (ax1, ay1, ax2, ay2, ax3, ay3) = if rel {
                    (
                        cur_x + x1,
                        cur_y + y1,
                        cur_x + x2,
                        cur_y + y2,
                        cur_x + x3,
                        cur_y + y3,
                    )
                } else {
                    (x1, y1, x2, y2, x3, y3)
                };
                cmds.push(PathCmd::CubicTo(ax1, ay1, ax2, ay2, ax3, ay3));
                last_cubic_ctrl = Some((ax2, ay2));
                last_quad_ctrl = None;
                cur_x = ax3;
                cur_y = ay3;
            }
            b'S' | b's' => {
                let rel = cmd == b's';
                let (Some(x2), Some(y2), Some(x3), Some(y3)) = (
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                ) else {
                    break;
                };
                let (ax1, ay1) = match last_cubic_ctrl {
                    Some((px, py)) => (2.0 * cur_x - px, 2.0 * cur_y - py),
                    None => (cur_x, cur_y),
                };
                let (ax2, ay2, ax3, ay3) = if rel {
                    (cur_x + x2, cur_y + y2, cur_x + x3, cur_y + y3)
                } else {
                    (x2, y2, x3, y3)
                };
                cmds.push(PathCmd::CubicTo(ax1, ay1, ax2, ay2, ax3, ay3));
                last_cubic_ctrl = Some((ax2, ay2));
                last_quad_ctrl = None;
                cur_x = ax3;
                cur_y = ay3;
            }
            b'Q' | b'q' => {
                let rel = cmd == b'q';
                let (Some(x1), Some(y1), Some(x2), Some(y2)) = (
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                ) else {
                    break;
                };
                let (ax1, ay1, ax2, ay2) = if rel {
                    (cur_x + x1, cur_y + y1, cur_x + x2, cur_y + y2)
                } else {
                    (x1, y1, x2, y2)
                };
                cmds.push(PathCmd::QuadTo(ax1, ay1, ax2, ay2));
                last_quad_ctrl = Some((ax1, ay1));
                last_cubic_ctrl = None;
                cur_x = ax2;
                cur_y = ay2;
            }
            b'T' | b't' => {
                let rel = cmd == b't';
                let (Some(x2), Some(y2)) =
                    (parse_svg_number(d, &mut i), parse_svg_number(d, &mut i))
                else {
                    break;
                };
                let (ax1, ay1) = match last_quad_ctrl {
                    Some((px, py)) => (2.0 * cur_x - px, 2.0 * cur_y - py),
                    None => (cur_x, cur_y),
                };
                let (ax2, ay2) = if rel { (cur_x + x2, cur_y + y2) } else { (x2, y2) };
                cmds.push(PathCmd::QuadTo(ax1, ay1, ax2, ay2));
                last_quad_ctrl = Some((ax1, ay1));
                last_cubic_ctrl = None;
                cur_x = ax2;
                cur_y = ay2;
            }
            b'A' | b'a' => {
                let rel = cmd == b'a';
                let (
                    Some(rx),
                    Some(ry),
                    Some(x_rot),
                    Some(large_arc),
                    Some(sweep),
                    Some(x),
                    Some(y),
                ) = (
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_flag(bytes, &mut i),
                    parse_svg_flag(bytes, &mut i),
                    parse_svg_number(d, &mut i),
                    parse_svg_number(d, &mut i),
                )
                else {
                    break;
                };
                let (nx, ny) = if rel { (cur_x + x, cur_y + y) } else { (x, y) };
                arc_to_cubics(
                    cur_x, cur_y, rx, ry, x_rot, large_arc, sweep, nx, ny, &mut cmds,
                );
                cur_x = nx;
                cur_y = ny;
                last_cubic_ctrl = None;
                last_quad_ctrl = None;
            }
            _ => {
                current_cmd = None;
            }
        }
    }

    cmds
}

fn skip_svg_ws_and_commas(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len()
        && matches!(bytes[*i], b' ' | b'\t' | b'\n' | b'\r' | b',')
    {
        *i += 1;
    }
}

fn parse_svg_flag(bytes: &[u8], i: &mut usize) -> Option<bool> {
    skip_svg_ws_and_commas(bytes, i);
    if *i >= bytes.len() {
        return None;
    }
    match bytes[*i] {
        b'0' => {
            *i += 1;
            Some(false)
        }
        b'1' => {
            *i += 1;
            Some(true)
        }
        _ => None,
    }
}

fn parse_svg_number(s: &str, i: &mut usize) -> Option<f32> {
    let bytes = s.as_bytes();
    skip_svg_ws_and_commas(bytes, i);
    let start = *i;
    if *i >= bytes.len() {
        return None;
    }

    if bytes[*i] == b'+' || bytes[*i] == b'-' {
        *i += 1;
    }
    let mut has_digits = false;
    while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        has_digits = true;
        *i += 1;
    }
    if *i < bytes.len() && bytes[*i] == b'.' {
        *i += 1;
        while *i < bytes.len() && bytes[*i].is_ascii_digit() {
            has_digits = true;
            *i += 1;
        }
    }
    if !has_digits {
        *i = start;
        return None;
    }
    if *i < bytes.len() && (bytes[*i] == b'e' || bytes[*i] == b'E') {
        let exp_mark = *i;
        *i += 1;
        if *i < bytes.len() && (bytes[*i] == b'+' || bytes[*i] == b'-') {
            *i += 1;
        }
        let mut exp_digits = false;
        while *i < bytes.len() && bytes[*i].is_ascii_digit() {
            exp_digits = true;
            *i += 1;
        }
        if !exp_digits {
            *i = exp_mark;
        }
    }

    s[start..*i].parse::<f32>().ok()
}

/// Converts an SVG elliptical arc from `(x0, y0)` to `(x, y)` into one or more
/// `PathCmd::CubicTo` segments (or `LineTo` for degenerate radii).
#[allow(clippy::too_many_arguments)]
fn arc_to_cubics(
    x0: f32,
    y0: f32,
    rx_in: f32,
    ry_in: f32,
    x_axis_rotation_deg: f32,
    large_arc: bool,
    sweep: bool,
    x: f32,
    y: f32,
    out: &mut Vec<PathCmd>,
) {
    if (x0 - x).abs() < 1e-6 && (y0 - y).abs() < 1e-6 {
        return;
    }
    let mut rx = rx_in.abs() as f64;
    let mut ry = ry_in.abs() as f64;
    if rx < 1e-6 || ry < 1e-6 {
        out.push(PathCmd::LineTo(x, y));
        return;
    }

    let phi = (x_axis_rotation_deg as f64).to_radians();
    let cos_phi = phi.cos();
    let sin_phi = phi.sin();

    let dx2 = ((x0 - x) as f64) * 0.5;
    let dy2 = ((y0 - y) as f64) * 0.5;
    let x1p = cos_phi * dx2 + sin_phi * dy2;
    let y1p = -sin_phi * dx2 + cos_phi * dy2;

    // Ensure radii are large enough.
    let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
    }

    let rx2 = rx * rx;
    let ry2 = ry * ry;
    let x1p2 = x1p * x1p;
    let y1p2 = y1p * y1p;

    let num = (rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2).max(0.0);
    let den = rx2 * y1p2 + ry2 * x1p2;
    let coef = if den.abs() < 1e-12 {
        0.0
    } else {
        (num / den).sqrt() * if large_arc == sweep { -1.0 } else { 1.0 }
    };

    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * (-ry * x1p / rx);

    let cx = cos_phi * cxp - sin_phi * cyp + ((x0 + x) as f64) * 0.5;
    let cy = sin_phi * cxp + cos_phi * cyp + ((y0 + y) as f64) * 0.5;

    let ux = (x1p - cxp) / rx;
    let uy = (y1p - cyp) / ry;
    let vx = (-x1p - cxp) / rx;
    let vy = (-y1p - cyp) / ry;

    let theta1 = vec_angle(1.0, 0.0, ux, uy);
    let mut dtheta = vec_angle(ux, uy, vx, vy);
    if !sweep && dtheta > 0.0 {
        dtheta -= std::f64::consts::TAU;
    } else if sweep && dtheta < 0.0 {
        dtheta += std::f64::consts::TAU;
    }

    let segs = (dtheta.abs() / (std::f64::consts::FRAC_PI_2)).ceil().max(1.0) as usize;
    let delta = dtheta / (segs as f64);
    let alpha = (4.0 / 3.0) * (delta * 0.25).tan();

    let mut t1 = theta1;
    for _ in 0..segs {
        let t2 = t1 + delta;
        let (sin1, cos1) = t1.sin_cos();
        let (sin2, cos2) = t2.sin_cos();

        let p1x = cos1 - alpha * sin1;
        let p1y = sin1 + alpha * cos1;
        let p2x = cos2 + alpha * sin2;
        let p2y = sin2 - alpha * cos2;
        let ex = cos2;
        let ey = sin2;

        let map = |px: f64, py: f64| -> (f32, f32) {
            let sx = rx * px;
            let sy = ry * py;
            (
                (cos_phi * sx - sin_phi * sy + cx) as f32,
                (sin_phi * sx + cos_phi * sy + cy) as f32,
            )
        };

        let (c1x, c1y) = map(p1x, p1y);
        let (c2x, c2y) = map(p2x, p2y);
        let (end_x, end_y) = map(ex, ey);
        out.push(PathCmd::CubicTo(c1x, c1y, c2x, c2y, end_x, end_y));
        t1 = t2;
    }
}

fn vec_angle(ux: f64, uy: f64, vx: f64, vy: f64) -> f64 {
    let dot = ux * vx + uy * vy;
    let len = ((ux * ux + uy * uy) * (vx * vx + vy * vy)).sqrt();
    let cos_val = if len < 1e-12 {
        1.0
    } else {
        (dot / len).clamp(-1.0, 1.0)
    };
    let sign = if ux * vy - uy * vx < 0.0 { -1.0 } else { 1.0 };
    sign * cos_val.acos()
}

// ============================================================================
// Kotlin ImageVector.Builder Icon Parser
// ============================================================================

/// Parses a Kotlin Compose `ImageVector.Builder` / `materialIcon` icon file into
/// a [`ParsedIcon`] with normalized absolute [`PathCmd`]s.
pub fn parse_kotlin_icon(filename: &str, src: &str) -> Option<ParsedIcon> {
    let clean = strip_kotlin_comments(src);
    let viewport_w = extract_kt_named_float(&clean, "viewportWidth").unwrap_or(24.0);
    let viewport_h = extract_kt_named_float(&clean, "viewportHeight").unwrap_or(24.0);

    let mut cmds = Vec::new();
    let mut cur_x = 0.0f32;
    let mut cur_y = 0.0f32;
    let mut start_x = 0.0f32;
    let mut start_y = 0.0f32;
    let mut last_cubic_ctrl: Option<(f32, f32)> = None;
    let mut last_quad_ctrl: Option<(f32, f32)> = None;

    let bytes = clean.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Scan identifier tokens followed by `(`.
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let ident_start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &clean[ident_start..i];
            let mut j = i;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'(' {
                if let Some((args_str, rest)) = extract_paren_group(&clean[j..]) {
                    let consumed = clean.len() - rest.len();
                    let matched = match ident {
                        "moveTo" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 2 {
                                cmds.push(PathCmd::MoveTo(a[0], a[1]));
                                cur_x = a[0];
                                cur_y = a[1];
                                start_x = a[0];
                                start_y = a[1];
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "moveToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 2 {
                                let nx = cur_x + a[0];
                                let ny = cur_y + a[1];
                                cmds.push(PathCmd::MoveTo(nx, ny));
                                cur_x = nx;
                                cur_y = ny;
                                start_x = nx;
                                start_y = ny;
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "lineTo" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 2 {
                                cmds.push(PathCmd::LineTo(a[0], a[1]));
                                cur_x = a[0];
                                cur_y = a[1];
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "lineToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 2 {
                                let nx = cur_x + a[0];
                                let ny = cur_y + a[1];
                                cmds.push(PathCmd::LineTo(nx, ny));
                                cur_x = nx;
                                cur_y = ny;
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "horizontalLineTo" => {
                            let a = parse_kt_float_args(args_str);
                            if !a.is_empty() {
                                cmds.push(PathCmd::LineTo(a[0], cur_y));
                                cur_x = a[0];
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "horizontalLineToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if !a.is_empty() {
                                let nx = cur_x + a[0];
                                cmds.push(PathCmd::LineTo(nx, cur_y));
                                cur_x = nx;
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "verticalLineTo" => {
                            let a = parse_kt_float_args(args_str);
                            if !a.is_empty() {
                                cmds.push(PathCmd::LineTo(cur_x, a[0]));
                                cur_y = a[0];
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "verticalLineToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if !a.is_empty() {
                                let ny = cur_y + a[0];
                                cmds.push(PathCmd::LineTo(cur_x, ny));
                                cur_y = ny;
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        "curveTo" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 6 {
                                cmds.push(PathCmd::CubicTo(a[0], a[1], a[2], a[3], a[4], a[5]));
                                last_cubic_ctrl = Some((a[2], a[3]));
                                last_quad_ctrl = None;
                                cur_x = a[4];
                                cur_y = a[5];
                            }
                            true
                        }
                        "curveToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 6 {
                                let ax1 = cur_x + a[0];
                                let ay1 = cur_y + a[1];
                                let ax2 = cur_x + a[2];
                                let ay2 = cur_y + a[3];
                                let ax3 = cur_x + a[4];
                                let ay3 = cur_y + a[5];
                                cmds.push(PathCmd::CubicTo(ax1, ay1, ax2, ay2, ax3, ay3));
                                last_cubic_ctrl = Some((ax2, ay2));
                                last_quad_ctrl = None;
                                cur_x = ax3;
                                cur_y = ay3;
                            }
                            true
                        }
                        "reflectiveCurveTo" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 4 {
                                let (ax1, ay1) = match last_cubic_ctrl {
                                    Some((px, py)) => (2.0 * cur_x - px, 2.0 * cur_y - py),
                                    None => (cur_x, cur_y),
                                };
                                cmds.push(PathCmd::CubicTo(ax1, ay1, a[0], a[1], a[2], a[3]));
                                last_cubic_ctrl = Some((a[0], a[1]));
                                last_quad_ctrl = None;
                                cur_x = a[2];
                                cur_y = a[3];
                            }
                            true
                        }
                        "reflectiveCurveToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 4 {
                                let (ax1, ay1) = match last_cubic_ctrl {
                                    Some((px, py)) => (2.0 * cur_x - px, 2.0 * cur_y - py),
                                    None => (cur_x, cur_y),
                                };
                                let ax2 = cur_x + a[0];
                                let ay2 = cur_y + a[1];
                                let ax3 = cur_x + a[2];
                                let ay3 = cur_y + a[3];
                                cmds.push(PathCmd::CubicTo(ax1, ay1, ax2, ay2, ax3, ay3));
                                last_cubic_ctrl = Some((ax2, ay2));
                                last_quad_ctrl = None;
                                cur_x = ax3;
                                cur_y = ay3;
                            }
                            true
                        }
                        "quadTo" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 4 {
                                cmds.push(PathCmd::QuadTo(a[0], a[1], a[2], a[3]));
                                last_quad_ctrl = Some((a[0], a[1]));
                                last_cubic_ctrl = None;
                                cur_x = a[2];
                                cur_y = a[3];
                            }
                            true
                        }
                        "quadToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 4 {
                                let ax1 = cur_x + a[0];
                                let ay1 = cur_y + a[1];
                                let ax2 = cur_x + a[2];
                                let ay2 = cur_y + a[3];
                                cmds.push(PathCmd::QuadTo(ax1, ay1, ax2, ay2));
                                last_quad_ctrl = Some((ax1, ay1));
                                last_cubic_ctrl = None;
                                cur_x = ax2;
                                cur_y = ay2;
                            }
                            true
                        }
                        "reflectiveQuadTo" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 2 {
                                let (ax1, ay1) = match last_quad_ctrl {
                                    Some((px, py)) => (2.0 * cur_x - px, 2.0 * cur_y - py),
                                    None => (cur_x, cur_y),
                                };
                                cmds.push(PathCmd::QuadTo(ax1, ay1, a[0], a[1]));
                                last_quad_ctrl = Some((ax1, ay1));
                                last_cubic_ctrl = None;
                                cur_x = a[0];
                                cur_y = a[1];
                            }
                            true
                        }
                        "reflectiveQuadToRelative" => {
                            let a = parse_kt_float_args(args_str);
                            if a.len() >= 2 {
                                let (ax1, ay1) = match last_quad_ctrl {
                                    Some((px, py)) => (2.0 * cur_x - px, 2.0 * cur_y - py),
                                    None => (cur_x, cur_y),
                                };
                                let ax2 = cur_x + a[0];
                                let ay2 = cur_y + a[1];
                                cmds.push(PathCmd::QuadTo(ax1, ay1, ax2, ay2));
                                last_quad_ctrl = Some((ax1, ay1));
                                last_cubic_ctrl = None;
                                cur_x = ax2;
                                cur_y = ay2;
                            }
                            true
                        }
                        "arcTo" | "arcToRelative" => {
                            let rel = ident == "arcToRelative";
                            let parts = split_top_level_args(args_str);
                            if parts.len() >= 7 {
                                if let (
                                    Some(rx),
                                    Some(ry),
                                    Some(theta),
                                    Some(large),
                                    Some(sweep),
                                    Some(x),
                                    Some(y),
                                ) = (
                                    parse_kt_float(strip_named_arg(parts[0])),
                                    parse_kt_float(strip_named_arg(parts[1])),
                                    parse_kt_float(strip_named_arg(parts[2])),
                                    parse_kt_bool(strip_named_arg(parts[3])),
                                    parse_kt_bool(strip_named_arg(parts[4])),
                                    parse_kt_float(strip_named_arg(parts[5])),
                                    parse_kt_float(strip_named_arg(parts[6])),
                                ) {
                                    let (nx, ny) =
                                        if rel { (cur_x + x, cur_y + y) } else { (x, y) };
                                    arc_to_cubics(
                                        cur_x, cur_y, rx, ry, theta, large, sweep, nx, ny,
                                        &mut cmds,
                                    );
                                    cur_x = nx;
                                    cur_y = ny;
                                    last_cubic_ctrl = None;
                                    last_quad_ctrl = None;
                                }
                            }
                            true
                        }
                        "close" => {
                            if args_str.trim().is_empty() {
                                cmds.push(PathCmd::Close);
                                cur_x = start_x;
                                cur_y = start_y;
                                last_cubic_ctrl = None;
                                last_quad_ctrl = None;
                            }
                            true
                        }
                        _ => false,
                    };
                    if matched {
                        i = consumed;
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    if cmds.is_empty() {
        return None;
    }

    Some(ParsedIcon {
        name: file_stem(filename),
        viewport_w,
        viewport_h,
        cmds,
    })
}

fn extract_kt_named_float(src: &str, key: &str) -> Option<f32> {
    let mut pos = 0;
    while let Some(idx) = src[pos..].find(key) {
        let abs = pos + idx;
        let prev_ok = abs == 0
            || !src.as_bytes()[abs - 1].is_ascii_alphanumeric() && src.as_bytes()[abs - 1] != b'_';
        let after = &src[abs + key.len()..];
        if prev_ok {
            let trimmed = after.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                let val_part = after_eq.trim_start();
                let end = val_part
                    .find(|c: char| !c.is_ascii_digit() && !matches!(c, '.' | '-' | '+' | 'f' | 'F' | 'e' | 'E'))
                    .unwrap_or(val_part.len());
                if let Some(v) = parse_kt_float(&val_part[..end]) {
                    return Some(v);
                }
            }
        }
        pos = abs + key.len();
    }
    None
}

fn parse_kt_float_args(args: &str) -> Vec<f32> {
    split_top_level_args(args)
        .into_iter()
        .filter_map(|p| parse_kt_float(strip_named_arg(p)))
        .collect()
}

fn parse_kt_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

// ============================================================================
// Android VectorDrawable XML Icon Parser
// ============================================================================

/// Parses an Android VectorDrawable `.xml` file into a [`ParsedIcon`].
pub fn parse_xml_vector_icon(filename: &str, src: &str) -> Option<ParsedIcon> {
    let clean = strip_xml_comments(src);
    let viewport_w = extract_xml_attr(&clean, "android:viewportWidth")
        .and_then(|v| parse_kt_float(&v))
        .unwrap_or(24.0);
    let viewport_h = extract_xml_attr(&clean, "android:viewportHeight")
        .and_then(|v| parse_kt_float(&v))
        .unwrap_or(24.0);

    let mut cmds = Vec::new();
    for path_data in extract_all_xml_attrs(&clean, "android:pathData") {
        cmds.extend(parse_svg_path_data(&path_data));
    }

    if cmds.is_empty() {
        return None;
    }

    Some(ParsedIcon {
        name: file_stem(filename),
        viewport_w,
        viewport_h,
        cmds,
    })
}

fn strip_xml_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_attr(src: &str, attr: &str) -> Option<String> {
    extract_all_xml_attrs(src, attr).into_iter().next()
}

fn extract_all_xml_attrs(src: &str, attr: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut pos = 0;
    while let Some(idx) = src[pos..].find(attr) {
        let abs = pos + idx;
        let prev_ok = abs == 0
            || src.as_bytes()[abs - 1].is_ascii_whitespace()
            || src.as_bytes()[abs - 1] == b'<';
        let after = &src[abs + attr.len()..];
        if prev_ok {
            let trimmed = after.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                let val_start = after_eq.trim_start();
                if let Some(quote) = val_start.chars().next().filter(|&c| c == '"' || c == '\'') {
                    let inner = &val_start[1..];
                    if let Some(end_q) = inner.find(quote) {
                        values.push(inner[..end_q].to_string());
                        pos = abs + attr.len() + (after.len() - inner.len()) + end_q + 1;
                        continue;
                    }
                }
            }
        }
        pos = abs + attr.len();
    }
    values
}

fn file_stem(filename: &str) -> String {
    let base = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename);
    match base.rfind('.') {
        Some(dot) if dot > 0 => base[..dot].to_string(),
        _ => base.to_string(),
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-3
    }

    #[test]
    fn test_parse_material_shapes_primitives_and_custom() {
        let sample = r#"
        public sealed class MaterialShapes {
            public companion object {
                private val cornerRound15 = CornerRounding(radius = .15f)
                private val cornerRound20 = CornerRounding(radius = .2f)
                private val cornerRound30 = CornerRounding(radius = .3f)
                private val cornerRound50 = CornerRounding(radius = .5f)
                private val cornerRound100 = CornerRounding(radius = 1f)

                private val rotateNeg45 = Matrix().apply { rotateZ(-45f) }
                private val rotateNeg90 = Matrix().apply { rotateZ(-90f) }
                private val rotateNeg135 = Matrix().apply { rotateZ(-135f) }

                public val Circle: RoundedPolygon
                    get() = _circle ?: circle().normalized().also { _circle = it }
                public val Square: RoundedPolygon
                    get() = _square ?: square().normalized().also { _square = it }
                public val Slanted: RoundedPolygon
                    get() = _slanted ?: slanted().normalized().also { _slanted = it }
                public val Arch: RoundedPolygon
                    get() = _arch ?: arch().normalized().also { _arch = it }
                public val Cookie7Sided: RoundedPolygon
                    get() = _cookie7Sided ?: cookie7().normalized().also { _cookie7Sided = it }
                public val Oval: RoundedPolygon
                    get() = _oval ?: oval().normalized().also { _oval = it }

                internal fun circle(numVertices: Int = 10): RoundedPolygon {
                    return RoundedPolygon.circle(numVertices = numVertices)
                }

                internal fun square(): RoundedPolygon {
                    return RoundedPolygon.rectangle(width = 1f, height = 1f, rounding = cornerRound30)
                }

                internal fun slanted(): RoundedPolygon {
                    return customPolygon(
                        listOf(
                            PointNRound(Offset(0.926f, 0.970f), CornerRounding(0.189f, 0.811f)),
                            PointNRound(Offset(-0.021f, 0.967f), CornerRounding(0.187f, 0.057f)),
                        ),
                        2,
                    )
                }

                internal fun arch(): RoundedPolygon {
                    return RoundedPolygon(
                        numVertices = 4,
                        perVertexRounding =
                            listOf(cornerRound100, cornerRound100, cornerRound20, cornerRound20),
                    ).transformed(rotateNeg135)
                }

                internal fun cookie7(): RoundedPolygon {
                    return RoundedPolygon.star(
                        numVerticesPerRadius = 7,
                        innerRadius = .75f,
                        rounding = cornerRound50,
                    ).transformed(rotateNeg90)
                }

                internal fun oval(): RoundedPolygon {
                    val m = Matrix().apply { scale(1f, 0.64f) }
                    return RoundedPolygon.circle().transformed(m).transformed(rotateNeg45)
                }
            }
        }
        "#;

        let shapes = parse_material_shapes(sample);
        assert_eq!(shapes.len(), 6);

        assert_eq!(shapes[0].name, "Circle");
        assert_eq!(shapes[0].kind, ParsedShapeKind::Circle { num_vertices: 10 });
        assert!(approx(shapes[0].rotation_deg, 0.0));

        assert_eq!(shapes[1].name, "Square");
        assert_eq!(
            shapes[1].kind,
            ParsedShapeKind::Rectangle {
                width: 1.0,
                height: 1.0,
                rounding: 0.3,
            }
        );

        assert_eq!(shapes[2].name, "Slanted");
        match &shapes[2].kind {
            ParsedShapeKind::CustomVertices(verts) => {
                assert_eq!(verts.len(), 4);
                assert!(approx(verts[0].x, 0.926));
                assert!(approx(verts[0].y, 0.970));
                assert!(approx(verts[0].radius, 0.189));
                assert!(approx(verts[0].smoothing, 0.811));
            }
            other => panic!("expected CustomVertices for Slanted, got {other:?}"),
        }

        assert_eq!(shapes[3].name, "Arch");
        assert!(approx(shapes[3].rotation_deg, -135.0));
        match &shapes[3].kind {
            ParsedShapeKind::CustomVertices(verts) => {
                assert_eq!(verts.len(), 4);
                assert!(approx(verts[0].radius, 1.0));
                assert!(approx(verts[2].radius, 0.2));
            }
            other => panic!("expected CustomVertices for Arch, got {other:?}"),
        }

        assert_eq!(shapes[4].name, "Cookie7Sided");
        assert!(approx(shapes[4].rotation_deg, -90.0));
        assert_eq!(
            shapes[4].kind,
            ParsedShapeKind::Star {
                num_vertices_per_radius: 7,
                inner_radius: 0.75,
                rounding: 0.5,
                inner_rounding: None,
            }
        );

        assert_eq!(shapes[5].name, "Oval");
        assert!(approx(shapes[5].rotation_deg, -45.0));
        match &shapes[5].kind {
            ParsedShapeKind::CustomVertices(verts) => {
                assert_eq!(verts.len(), 8);
                let max_y = verts.iter().map(|v| v.y.abs()).fold(0.0f32, f32::max);
                assert!(approx(max_y, 0.64));
            }
            other => panic!("expected CustomVertices for Oval, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_material_shapes_upstream_file_if_present() {
        let path = "/tmp/androidx-m3e-ref/compose/material3/material3/src/commonMain/kotlin/androidx/compose/material3/MaterialShapes.kt";
        let Ok(src) = std::fs::read_to_string(path) else {
            return;
        };
        let shapes = parse_material_shapes(&src);
        assert_eq!(shapes.len(), 35, "Expected all 35 M3E shapes");
        let names: Vec<&str> = shapes.iter().map(|s| s.name.as_str()).collect();
        for expected in [
            "Circle",
            "Square",
            "Slanted",
            "Arch",
            "Fan",
            "Arrow",
            "SemiCircle",
            "Oval",
            "Pill",
            "Triangle",
            "Diamond",
            "ClamShell",
            "Pentagon",
            "Gem",
            "Sunny",
            "VerySunny",
            "Cookie4Sided",
            "Cookie6Sided",
            "Cookie7Sided",
            "Cookie9Sided",
            "Cookie12Sided",
            "Ghostish",
            "Clover4Leaf",
            "Clover8Leaf",
            "Burst",
            "SoftBurst",
            "Boom",
            "SoftBoom",
            "Flower",
            "Puffy",
            "PuffyDiamond",
            "PixelCircle",
            "PixelTriangle",
            "Bun",
            "Heart",
        ] {
            assert!(names.contains(&expected), "Missing shape: {expected}");
        }
        // Verify mirroring & non-empty vertices on Heart and Puffy
        let heart = shapes.iter().find(|s| s.name == "Heart").unwrap();
        match &heart.kind {
            ParsedShapeKind::CustomVertices(v) => assert_eq!(v.len(), 7),
            other => panic!("unexpected Heart kind: {other:?}"),
        }
    }

    #[test]
    fn test_parse_svg_path_data_all_commands() {
        // Tests M, implicit L, l, H, h, V, v, C, S, Q, T, A (compact flags), Z
        let d = "M10,10 20,10 l5,5 H30 h-5 V25 v-5 C25,20 20,25 15,25 S5,20 5,15 Q5,10 8,10 T10,10 a2,2 0 104,0 Z";
        let cmds = parse_svg_path_data(d);
        assert!(matches!(cmds[0], PathCmd::MoveTo(x, y) if approx(x, 10.0) && approx(y, 10.0)));
        assert!(matches!(cmds[1], PathCmd::LineTo(x, y) if approx(x, 20.0) && approx(y, 10.0)));
        assert!(matches!(cmds[2], PathCmd::LineTo(x, y) if approx(x, 25.0) && approx(y, 15.0)));
        assert!(matches!(cmds[3], PathCmd::LineTo(x, y) if approx(x, 30.0) && approx(y, 15.0)));
        assert!(matches!(cmds[4], PathCmd::LineTo(x, y) if approx(x, 25.0) && approx(y, 15.0)));
        assert!(matches!(cmds[5], PathCmd::LineTo(x, y) if approx(x, 25.0) && approx(y, 25.0)));
        assert!(matches!(cmds[6], PathCmd::LineTo(x, y) if approx(x, 25.0) && approx(y, 20.0)));
        assert!(matches!(cmds[7], PathCmd::CubicTo(..)));
        // Smooth cubic reflection of (20,25) across (15,25) -> (10,25)
        assert!(matches!(
            cmds[8],
            PathCmd::CubicTo(x1, y1, x2, y2, x3, y3)
            if approx(x1, 10.0) && approx(y1, 25.0) && approx(x2, 5.0) && approx(y2, 20.0) && approx(x3, 5.0) && approx(y3, 15.0)
        ));
        assert!(matches!(cmds[9], PathCmd::QuadTo(..)));
        // Smooth quad reflection of (5,10) across (8,10) -> (11,10)
        assert!(matches!(
            cmds[10],
            PathCmd::QuadTo(x1, y1, x2, y2)
            if approx(x1, 11.0) && approx(y1, 10.0) && approx(x2, 10.0) && approx(y2, 10.0)
        ));
        // Arc converts to CubicTo segments ending at (14, 10), followed by Close.
        assert!(matches!(cmds.last(), Some(PathCmd::Close)));
        let before_close = cmds[cmds.len() - 2];
        assert!(matches!(
            before_close,
            PathCmd::CubicTo(_, _, _, _, ex, ey) if approx(ex, 14.0) && approx(ey, 10.0)
        ));
    }

    #[test]
    fn test_parse_kotlin_icon() {
        let kt = r#"
        val Home: ImageVector = ImageVector.Builder(
            name = "Filled.Home",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24.0f,
            viewportHeight = 24.0f,
        ).apply {
            path(fill = SolidColor(Color.Black)) {
                moveTo(10.0f, 20.0f)
                verticalLineToRelative(-6.0f)
                horizontalLineToRelative(4.0f)
                verticalLineTo(20.0f)
                lineToRelative(5.0f, 0.0f)
                curveTo(20.0f, 20.0f, 21.0f, 19.0f, 21.0f, 18.0f)
                reflectiveCurveToRelative(-1.0f, -2.0f, -2.0f, -2.0f)
                quadTo(15.0f, 12.0f, 12.0f, 3.0f)
                quadToRelative(-2.0f, 4.0f, -4.0f, 9.0f)
                close()
            }
        }.build()
        "#;

        let icon = parse_kotlin_icon("icons/Home.kt", kt).expect("should parse kotlin icon");
        assert_eq!(icon.name, "Home");
        assert!(approx(icon.viewport_w, 24.0));
        assert!(approx(icon.viewport_h, 24.0));
        assert_eq!(icon.cmds.len(), 10);
        assert_eq!(icon.cmds[0], PathCmd::MoveTo(10.0, 20.0));
        assert_eq!(icon.cmds[1], PathCmd::LineTo(10.0, 14.0));
        assert_eq!(icon.cmds[2], PathCmd::LineTo(14.0, 14.0));
        assert_eq!(icon.cmds[3], PathCmd::LineTo(14.0, 20.0));
        assert_eq!(icon.cmds[4], PathCmd::LineTo(19.0, 20.0));
        assert_eq!(icon.cmds[5], PathCmd::CubicTo(20.0, 20.0, 21.0, 19.0, 21.0, 18.0));
        // Reflection of (21,19) across (21,18) is (21,17)
        assert_eq!(icon.cmds[6], PathCmd::CubicTo(21.0, 17.0, 20.0, 16.0, 19.0, 16.0));
        assert_eq!(icon.cmds[7], PathCmd::QuadTo(15.0, 12.0, 12.0, 3.0));
        assert_eq!(icon.cmds[8], PathCmd::QuadTo(10.0, 7.0, 8.0, 12.0));
        assert_eq!(icon.cmds[9], PathCmd::Close);
    }

    #[test]
    fn test_parse_xml_vector_icon() {
        let xml = r##"
        <vector xmlns:android="http://schemas.android.com/apk/res/android"
            android:width="24dp"
            android:height="24dp"
            android:viewportWidth="960"
            android:viewportHeight="960">
            <!-- comment with android:pathData="M0,0" should be ignored -->
            <path
                android:fillColor="#FF000000"
                android:pathData="M240,760h120v-240h240v240h120v-360L480,220 240,400v360Z"/>
        </vector>
        "##;

        let icon = parse_xml_vector_icon("res/drawable/ic_home_24.xml", xml)
            .expect("should parse xml vector icon");
        assert_eq!(icon.name, "ic_home_24");
        assert!(approx(icon.viewport_w, 960.0));
        assert!(approx(icon.viewport_h, 960.0));
        assert_eq!(icon.cmds[0], PathCmd::MoveTo(240.0, 760.0));
        assert_eq!(icon.cmds[1], PathCmd::LineTo(360.0, 760.0));
        assert_eq!(icon.cmds[2], PathCmd::LineTo(360.0, 520.0));
        assert_eq!(icon.cmds[3], PathCmd::LineTo(600.0, 520.0));
        assert_eq!(icon.cmds[4], PathCmd::LineTo(600.0, 760.0));
        assert_eq!(icon.cmds[5], PathCmd::LineTo(720.0, 760.0));
        assert_eq!(icon.cmds[6], PathCmd::LineTo(720.0, 400.0));
        assert_eq!(icon.cmds[7], PathCmd::LineTo(480.0, 220.0));
        assert_eq!(icon.cmds[8], PathCmd::LineTo(240.0, 400.0));
        assert_eq!(icon.cmds[9], PathCmd::LineTo(240.0, 760.0));
        assert_eq!(icon.cmds[10], PathCmd::Close);
    }
}
