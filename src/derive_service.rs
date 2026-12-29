/// Blood-style `@derive(HttpApi)` service block parser & zero-dep Rust
/// router + loopback client code generator.

#[derive(Debug, Clone)]
pub struct ServiceRoute {
    pub http_method: String,
    pub path: String,
    pub fn_name: String,
    pub params: Vec<(String, String)>,
    pub return_type: String,
}

#[derive(Debug, Clone)]
pub struct DerivedService {
    pub name: String,
    pub routes: Vec<ServiceRoute>,
}

fn map_type(ty: &str) -> String {
    match ty.trim() {
        "String" | "&str" | "str" => "String".into(),
        other => other.to_string(),
    }
}

/// Parses `//@derive(HttpApi)` blocks placed directly above `service Name { ... }`.
pub fn parse_derived_services(source: &str) -> Vec<DerivedService> {
    let mut out = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        let derive_raw = t
            .strip_prefix("//@derive(")
            .or_else(|| t.strip_prefix("@derive("))
            .and_then(|s| s.strip_suffix(')'));
        let Some(d_str) = derive_raw else {
            i += 1;
            continue;
        };
        if !d_str.split(',').any(|d| d.trim().eq_ignore_ascii_case("HttpApi")) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < lines.len() && lines[j].trim().is_empty() {
            j += 1;
        }
        if j >= lines.len() || !lines[j].trim().starts_with("service ") {
            i += 1;
            continue;
        }
        let svc_name = lines[j]
            .trim()
            .trim_start_matches("service ")
            .split('{')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let mut routes = Vec::new();
        let mut pending_http: Option<(String, String)> = None;
        let mut k = j + 1;
        while k < lines.len() {
            let lt = lines[k].trim();
            if lt.starts_with('}') {
                break;
            }
            if let Some(attr) = lt
                .strip_prefix("//@http.")
                .or_else(|| lt.strip_prefix("@http."))
            {
                let verb = attr.split('(').next().unwrap_or("get").trim().to_ascii_uppercase();
                let path = attr
                    .split("path:")
                    .nth(1)
                    .and_then(|s| s.split('"').nth(1))
                    .unwrap_or("/")
                    .to_string();
                pending_http = Some((verb, path));
            } else if let Some(rest) = lt.strip_prefix("fn ") {
                let fn_name = rest.split('(').next().unwrap_or("").trim().to_string();
                let params_raw = rest
                    .split_once('(')
                    .and_then(|(_, r)| r.split_once(')'))
                    .map(|(mid, _)| mid)
                    .unwrap_or("");
                let mut params = Vec::new();
                for p in params_raw.split(',') {
                    if let Some((pn, pt)) = p.trim().split_once(':') {
                        params.push((pn.trim().to_string(), map_type(pt)));
                    }
                }
                let ret = rest
                    .split_once("->")
                    .map(|(_, r)| map_type(r.split('{').next().unwrap_or("String")))
                    .unwrap_or_else(|| "String".into());
                let (http_method, path) = pending_http
                    .take()
                    .unwrap_or_else(|| ("GET".into(), format!("/{}/{}", svc_name.to_ascii_lowercase(), fn_name)));
                routes.push(ServiceRoute {
                    http_method,
                    path,
                    fn_name,
                    params,
                    return_type: ret,
                });
            }
            k += 1;
        }
        if !svc_name.is_empty() && !routes.is_empty() {
            out.push(DerivedService { name: svc_name, routes });
        }
        i = k + 1;
    }
    out
}

/// Emits a zero-dependency Rust trait (`NameService`), loopback HTTP router
/// (`NameHttpApp<S>`), and typed loopback client (`NameHttpClient<'a, S>`).
pub fn emit_service_code(svc: &DerivedService) -> String {
    let mut out = String::new();
    let sname = &svc.name;

    out.push_str(&format!("pub trait {}Service {{\n", sname));
    for r in &svc.routes {
        let plist: Vec<String> = r.params.iter().map(|(n, t)| format!("{}: {}", n, t)).collect();
        out.push_str(&format!(
            "    fn {}(&self, {}) -> {};\n",
            r.fn_name,
            plist.join(", "),
            r.return_type
        ));
    }
    out.push_str("}\n\n");

    out.push_str(&format!(
        "pub struct {sname}HttpApp<S: {sname}Service> {{\n    service: S,\n}}\n\n\
         impl<S: {sname}Service> {sname}HttpApp<S> {{\n\
             pub fn new(service: S) -> Self {{ Self {{ service }} }}\n\
             pub fn dispatch(&self, method: &str, path: &str) -> (u16, String) {{\n\
                 let _m = method.to_ascii_uppercase();\n\
                 let p_segs: Vec<&str> = path.split('/').filter(|x| !x.is_empty()).collect();\n"
    ));

    for r in &svc.routes {
        let pattern_segs: Vec<&str> = r.path.split('/').filter(|x| !x.is_empty()).collect();
        out.push_str(&format!(
            "        if _m == \"{}\" && p_segs.len() == {} {{\n",
            r.http_method,
            pattern_segs.len()
        ));
        let mut conds = Vec::new();
        let mut extracts = Vec::new();
        for (idx, seg) in pattern_segs.iter().enumerate() {
            if let Some(pname) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                let pty = r
                    .params
                    .iter()
                    .find(|(n, _)| n == pname)
                    .map(|(_, t)| t.as_str())
                    .unwrap_or("String");
                if pty == "String" {
                    extracts.push(format!("let {} = p_segs[{}].to_string();", pname, idx));
                } else {
                    extracts.push(format!(
                        "let Ok({n}) = p_segs[{i}].parse::<{t}>() else {{ return (400, \"bad param\".to_string()); }};",
                        n = pname,
                        i = idx,
                        t = pty
                    ));
                }
            } else {
                conds.push(format!("p_segs[{}] == \"{}\"", idx, seg));
            }
        }
        if !conds.is_empty() {
            out.push_str(&format!("            if {} {{\n", conds.join(" && ")));
        }
        for e in &extracts {
            out.push_str(&format!("                {}\n", e));
        }
        let call_args: Vec<String> = r.params.iter().map(|(n, _)| n.clone()).collect();
        out.push_str(&format!(
            "                let res = self.service.{}({});\n                return (200, format!(\"{{:?}}\", res));\n",
            r.fn_name,
            call_args.join(", ")
        ));
        if !conds.is_empty() {
            out.push_str("            }\n");
        }
        out.push_str("        }\n");
    }
    out.push_str("        (404, \"not found\".to_string())\n    }\n}\n\n");

    out.push_str(&format!(
        "pub struct {sname}HttpClient<'a, S: {sname}Service> {{\n    app: &'a {sname}HttpApp<S>,\n}}\n\n\
         impl<'a, S: {sname}Service> {sname}HttpClient<'a, S> {{\n\
             pub fn new(app: &'a {sname}HttpApp<S>) -> Self {{ Self {{ app }} }}\n"
    ));
    for r in &svc.routes {
        let plist: Vec<String> = r.params.iter().map(|(n, t)| format!("{}: {}", n, t)).collect();
        let path_fmt = &r.path;
        out.push_str(&format!(
            "    pub fn {}(&self, {}) -> (u16, String) {{\n        let p = format!(\"{}\");\n        self.app.dispatch(\"{}\", &p)\n    }}\n",
            r.fn_name,
            plist.join(", "),
            path_fmt,
            r.http_method
        ));
    }
    out.push_str("}\n\n");
    out
}
