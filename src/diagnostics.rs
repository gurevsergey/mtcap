use crate::cli::{on_path, pick_device, Opts};
use crate::{
    act, address_fits,
    api::{Api, Row},
    config::Config,
    endpoint, host_names, open, report, resolve_host,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

pub fn output(value: Value, machine: bool) {
    if machine {
        println!("{value}");
        return;
    }
    for (key, val) in value.as_object().into_iter().flatten() {
        if key == "schema_version" {
            continue;
        }
        println!("{key}");
        if let Some(items) = val.as_array() {
            for item in items {
                println!("  {item}");
            }
        } else {
            println!("  {val}");
        }
    }
}

fn table(api: &mut Api, path: &str, fields: &str, unknown: &mut Vec<String>) -> Vec<Row> {
    api.run(&[path, &format!("=.proplist={fields}")])
        .unwrap_or_else(|e| {
            unknown.push(format!("{path}: {e}"));
            Vec::new()
        })
}

pub fn flows(opts: Opts) -> Result<(), String> {
    let cfg = Config::load()?;
    let device = pick_device(&cfg, opts.positional.get(1))?;
    let (mut api, _) = open(device)?;
    let names = if opts.ip.is_some() || !opts.no_names {
        host_names(Some(&mut api), Some(device), &cfg)
    } else {
        Default::default()
    };
    let filter = opts
        .ip
        .as_ref()
        .map(|f| resolve_host(f, &names))
        .transpose()?;
    let ports: Vec<_> = opts.port.iter().flat_map(|p| p.split(',')).collect();
    let mut unknown =
        vec!["Actual per-packet routing table, egress and ECMP member are unknown.".into()];
    let mut flows = Vec::new();
    let mut rules = Vec::new();
    let mut candidates = BTreeMap::new();
    let mut snapshots = BTreeMap::new();
    let mut tracked = Vec::new();
    for family in ["ip", "ipv6"] {
        let path = |menu: &str| format!("/{family}/{menu}/print");
        tracked.extend(table(&mut api,&path("firewall/connection"),
            "protocol,src-address,dst-address,src-port,dst-port,reply-src-address,reply-dst-address,reply-src-port,reply-dst-port,connection-mark,srcnat,dstnat,fasttrack,hw-offload,tcp-state,orig-bytes,repl-bytes,orig-packets,repl-packets,timeout",&mut unknown));
        let mangle=table(&mut api,&path("firewall/mangle"),".id,chain,action,connection-mark,new-routing-mark,new-connection-mark,passthrough,disabled,src-address,dst-address,in-interface,out-interface,jump-target,protocol,routing-mark",&mut unknown);
        let routes=table(&mut api,&path("route"),"dst-address,routing-table,routing-mark,active,gateway,immediate-gw,gateway-status,ecmp,distance",&mut unknown);
        rules.push(json!({"family":family,"mangle_in_router_order":mangle}));
        snapshots.insert(family, (mangle, routes));
    }
    for row in tracked {
        let val = |key| row.get(key).map_or("", String::as_str);
        let (src, sp) = endpoint(val("src-address"));
        let (dst, dp) = endpoint(val("dst-address"));
        let (reply_src, rsp) = endpoint(val("reply-src-address"));
        let (reply_dst, rdp) = endpoint(val("reply-dst-address"));
        if filter.as_ref().is_some_and(|f| {
            ![src, dst, reply_src, reply_dst]
                .iter()
                .any(|addr| address_fits(addr, f))
        }) || opts
            .src
            .is_some_and(|ip| src.parse::<IpAddr>().ok() != Some(ip))
            || opts
                .dst
                .is_some_and(|ip| dst.parse::<IpAddr>().ok() != Some(ip))
            || (!ports.is_empty()
                && ![
                    sp,
                    dp,
                    rsp,
                    rdp,
                    val("src-port"),
                    val("dst-port"),
                    val("reply-src-port"),
                    val("reply-dst-port"),
                ]
                .iter()
                .any(|p| ports.contains(p)))
        {
            continue;
        }
        let family = if dst.parse::<std::net::Ipv6Addr>().is_ok() {
            "ipv6"
        } else {
            "ip"
        };
        let (mangle, routes) = &snapshots[family];
        let mark = val("connection-mark");
        let tables: Vec<_> = mangle
            .iter()
            .filter(|r| {
                r.get("disabled").is_none_or(|v| v != "true")
                    && !mark.is_empty()
                    && r.get("action").is_some_and(|v| v == "mark-routing")
                    && r.get("connection-mark").is_some_and(|v| v == mark)
            })
            .filter_map(|r| r.get("new-routing-mark"))
            .collect();
        for address in [dst, reply_src] {
            if address.parse::<IpAddr>().is_ok() {
                candidates
                    .entry(address.to_owned())
                    .or_insert_with(|| json!(act::best_routes(routes, address)));
            }
        }
        let bytes = val("orig-bytes")
            .parse::<u64>()
            .unwrap_or(0)
            .saturating_add(val("repl-bytes").parse::<u64>().unwrap_or(0));
        flows.push(json!({"bytes":bytes,"observed":row,"source_name":names.get(src),"destination_name":names.get(dst),"inferred_table_candidates":tables}));
    }
    flows.sort_by_key(|r| std::cmp::Reverse(r["bytes"].as_u64().unwrap_or_default()));
    let policy_fields = ".id,src-address,dst-address,interface,routing-mark,action,table,disabled";
    let (routing_rules, legacy_rules) = match api.run(&[
        "/routing/rule/print",
        &format!("=.proplist={policy_fields}"),
    ]) {
        Ok(rows) => (rows, Vec::new()),
        Err(e) => {
            unknown.push(format!("/routing/rule/print: {e}"));
            (
                Vec::new(),
                table(
                    &mut api,
                    "/ip/route/rule/print",
                    policy_fields,
                    &mut unknown,
                ),
            )
        }
    };
    let vrfs = match api.run(&["/ip/vrf/print", "=.proplist=name,interfaces,disabled"]) {
        Ok(rows) => rows,
        Err(e) => {
            unknown.push(format!("/ip/vrf/print: {e}"));
            table(
                &mut api,
                "/ip/route/vrf/print",
                "routing-mark,interfaces,disabled",
                &mut unknown,
            )
        }
    };
    let places = crate::geo::lookup(&candidates.keys().cloned().collect::<Vec<_>>());
    if !opts.json && opts.positional.first().is_some_and(|s| s == "conns") {
        println!("PROTO  ORIGINAL SOURCE → DESTINATION   REPLY SOURCE → DESTINATION   MARK   TABLE CANDIDATES   BYTES");
        for flow in &flows {
            let r = &flow["observed"];
            let val = |k: &str| r[k].as_str().unwrap_or("?");
            let endpoint_text = |address: &str, port: &str| {
                let (ip, inline) = endpoint(val(address));
                let name = if opts.no_names {
                    ip
                } else {
                    names.get(ip).map_or(ip, String::as_str)
                };
                let p = r[port].as_str().unwrap_or(inline);
                if p.is_empty() {
                    name.into()
                } else if name.contains(':') {
                    format!("[{name}]:{p}")
                } else {
                    format!("{name}:{p}")
                }
            };
            println!(
                "{}  {} → {}   {} → {}   {}   {}   {}",
                val("protocol"),
                endpoint_text("src-address", "src-port"),
                endpoint_text("dst-address", "dst-port"),
                endpoint_text("reply-src-address", "reply-src-port"),
                endpoint_text("reply-dst-address", "reply-dst-port"),
                val("connection-mark"),
                flow["inferred_table_candidates"],
                flow["bytes"]
            );
        }
        for reason in unknown {
            eprintln!("unknown: {reason}");
        }
        return Ok(());
    }
    output(
        json!({"schema_version":1,"places":places,"flows":flows,"mangle":rules,"routing_rules":routing_rules,"ros6_rules":legacy_rules,
        "vrf":vrfs,"candidate_routes_by_destination":candidates,"unknown":unknown}),
        opts.json,
    );
    Ok(())
}

pub fn doctor(opts: Opts) -> Result<(), String> {
    if opts.check_deps {
        let deps: BTreeMap<_, _> = [
            "tshark",
            "dumpcap",
            "ip",
            "wireshark",
            "mergecap",
            "editcap",
        ]
        .into_iter()
        .map(|p| (p, on_path(p)))
        .collect();
        output(json!({"schema_version":1,"dependencies":deps}), opts.json);
        if ["tshark", "dumpcap", "ip"].iter().any(|p| !deps[p]) {
            return Err("required capture dependencies missing".into());
        }
        return Ok(());
    }
    if let Some(file) = opts.positional.get(1).filter(|f| Path::new(f).is_file()) {
        if opts.probe {
            return Err("--probe requires a device".into());
        }
        // Include the return direction so a request and its reply stay together.
        let endpoint_filter = |ip: IpAddr, direction: &str| {
            let fam = if ip.is_ipv4() { "ip" } else { "ipv6" };
            let mut terms = vec![format!("{fam}.{direction} == {ip}")];
            if ip.is_ipv4() {
                terms.push(format!("arp.{direction}.proto_ipv4 == {ip}"));
                terms.push(format!("dhcp.ip.your == {ip} || dhcp.ip.client == {ip} || dhcp.option.requested_ip_address == {ip}"));
            } else {
                terms.push(format!(
                    "icmpv6.nd.ns.target_address == {ip} || icmpv6.nd.na.target_address == {ip}"
                ));
            }
            format!("({})", terms.join(" || "))
        };
        let directions = [("src", "dst"), ("dst", "src")];
        let filter = directions
            .iter()
            .filter_map(|(s, d)| {
                let terms: Vec<_> = [(opts.src, *s), (opts.dst, *d)]
                    .into_iter()
                    .filter_map(|(ip, field)| ip.map(|addr| endpoint_filter(addr, field)))
                    .collect();
                (!terms.is_empty()).then(|| format!("({})", terms.join(" && ")))
            })
            .collect::<Vec<_>>()
            .join(" || ");
        let mut evidence = BTreeMap::<String, (u64, Vec<u64>)>::new();
        report::rows(
            Path::new(file),
            &filter,
            &[
                "frame.number",
                "dns.flags.response",
                "dhcp.option.dhcp",
                "arp.opcode",
                "icmpv6.type",
                "icmp.type",
                "icmp.code",
                "ip.flags.df",
                "tcp.flags.syn",
                "tcp.flags.ack",
                "tcp.analysis.acks_frame",
                "tcp.flags.reset",
                "icmpv6.mtu",
                "icmp.mtu",
                "tcp.stream",
                "dhcp.id",
                "dns.id",
                "gre.proto",
            ],
            |r| {
                let mut add = |name: String| {
                    let key = if evidence.len() >= 512 && !evidence.contains_key(&name) {
                        "additional evidence groups".into()
                    } else {
                        name
                    };
                    let item = evidence.entry(key).or_default();
                    item.0 += 1;
                    if item.1.len() < 8 {
                        item.1.push(r[0].parse().unwrap_or(0));
                    }
                };
                if r[4] == "2" || (r[5] == "3" && r[6] == "4") {
                    add(format!(
                        "packet too big / fragmentation needed, MTU {}{}",
                        r[12], r[13]
                    ));
                }
                if matches!(r[5], "3" | "4" | "5" | "11" | "12")
                    || matches!(r[4], "1" | "2" | "3" | "4")
                {
                    return; // tshark also exposes fields from the quoted packet.
                }
                if !r[1].is_empty() {
                    add(format!(
                        "DNS {} id {}",
                        if report::present(r[1]) {
                            "answer"
                        } else {
                            "query"
                        },
                        r[16]
                    ));
                }
                if !r[2].is_empty() {
                    add(format!(
                        "DHCP {} xid {}",
                        match r[2] {
                            "1" => "Discover",
                            "2" => "Offer",
                            "3" => "Request",
                            "5" => "ACK",
                            "6" => "NAK",
                            v => v,
                        },
                        r[15]
                    ));
                }
                if !r[3].is_empty() {
                    add(format!("ARP opcode {}", r[3]));
                }
                if matches!(r[4], "135" | "136") {
                    add(format!("ND type {}", r[4]));
                }
                if report::present(r[7]) {
                    add("IPv4 DF set".into());
                }
                if !r[17].is_empty() {
                    add("GRE encapsulation".into());
                }
                if report::present(r[8]) || report::present(r[11]) || !r[10].is_empty() {
                    let stage = if report::present(r[11]) {
                        "RST"
                    } else if report::present(r[8]) && report::present(r[9]) {
                        "SYN-ACK"
                    } else if report::present(r[8]) {
                        "SYN"
                    } else {
                        "ACK"
                    };
                    add(format!("TCP stream {} {stage}", r[14]));
                }
            },
        )?;
        output(
            json!({"schema_version":1,"observed_counts_and_frame_numbers":evidence,"confidence":"direct observation at this capture point",
        "unknown":"Missing frames, broadcast discovery outside the endpoint filter, asymmetric paths and offload limit visibility.",
        "next_action":"Compare the same transaction on both sides. For DHCP check bridge PVID/VLAN membership with mtcap l2."}),
            opts.json,
        );
        return Ok(());
    }
    router(opts, false)
}

pub fn router(opts: Opts, l2: bool) -> Result<(), String> {
    let cfg = Config::load()?;
    let device = pick_device(&cfg, opts.positional.get(1))?;
    let (mut api, _) = open(device)?;
    let mut unknown =
        vec!["FastTrack and hardware offload can hide packets from this capture point.".into()];
    let mut observed = BTreeMap::new();
    let vlan_menu = "/interface/bridge/vlan/print";
    let mut vlan_table_read = false;
    let menus: &[(&str, &str)] = if l2 {
        &[
        ("/interface/bridge/print","name,vlan-filtering,protocol-mode"),
        ("/interface/bridge/port/print",".id,bridge,interface,pvid,frame-types,ingress-filtering,hw,hw-offload,inactive,role"),
        ("/interface/bridge/vlan/print","bridge,vlan-ids,tagged,untagged,current-tagged,current-untagged,disabled"),
        ("/interface/bridge/host/print","bridge,vid,mac-address,on-interface,external"),
        ("/ip/neighbor/print","interface,identity,discovered-by,mac-address,platform")
    ]
    } else {
        &[
            (
                "/interface/print",
                "name,running,link-downs,rx-error,tx-error,rx-drop,tx-drop",
            ),
            (
                "/interface/ethernet/print",
                ".id,name,auto-negotiation,advertise,mtu",
            ),
            ("/ip/arp/print", "address,interface,status"),
            ("/ipv6/neighbor/print", "address,interface,status"),
        ]
    };
    for &(path, fields) in menus {
        let previous_errors = unknown.len();
        let rows = table(&mut api, path, fields, &mut unknown);
        if path == vlan_menu {
            vlan_table_read = previous_errors == unknown.len();
        }
        observed.insert(path.to_string(), rows);
    }
    if !l2 && (opts.src.is_some() || opts.dst.is_some()) {
        for menu in ["/ip/arp/print", "/ipv6/neighbor/print"] {
            if let Some(rows) = observed.get_mut(menu) {
                rows.retain(|r| {
                    r.get("address")
                        .and_then(|v| v.parse::<IpAddr>().ok())
                        .is_some_and(|a| Some(a) == opts.src || Some(a) == opts.dst)
                });
            }
        }
        if let Some(dst) = opts.dst {
            let path = if dst.is_ipv4() {
                "/ip/route/print"
            } else {
                "/ipv6/route/print"
            };
            let routes = table(
                &mut api,
                path,
                "dst-address,routing-table,routing-mark,active,gateway,immediate-gw,distance",
                &mut unknown,
            );
            observed.insert(
                "candidate_routes_to_destination".into(),
                act::best_routes(&routes, &dst.to_string())
                    .into_iter()
                    .cloned()
                    .collect(),
            );
        }
    }
    let mut findings = Vec::new();
    let (list, monitor) = if l2 {
        (
            "/interface/bridge/port/print",
            "/interface/bridge/port/monitor",
        )
    } else {
        ("/interface/ethernet/print", "/interface/ethernet/monitor")
    };
    let mut monitors = Vec::new();
    for row in &observed[list] {
        if let Some(id) = row.get(".id") {
            match api.run(&[monitor, &format!("=numbers={id}"), "=once="]) {
                Ok(rows) => monitors.push(
                    json!({"interface":row.get("interface").or(row.get("name")),"status":rows}),
                ),
                Err(e) => unknown.push(format!("{monitor} {id}: {e}")),
            }
        }
        if l2 {
            if let (Some(bridge), Some(port), Some(pvid)) =
                (row.get("bridge"), row.get("interface"), row.get("pvid"))
            {
                let filtering = observed["/interface/bridge/print"].iter().any(|r| {
                    r.get("name") == Some(bridge)
                        && r.get("vlan-filtering").is_some_and(|v| v == "true")
                });
                let admits = row
                    .get("frame-types")
                    .is_none_or(|v| v != "admit-only-vlan-tagged");
                let vlans = &observed[vlan_menu];
                if filtering
                    && admits
                    && vlan_table_read
                    && !vlans.iter().any(|v| {
                        v.get("disabled").is_none_or(|value| value != "true")
                            && v.get("bridge") == Some(bridge)
                            && v.get("vlan-ids").is_some_and(|ids| {
                                ids.split([',', ';']).any(|s| {
                                    s == pvid
                                        || s.split_once('-').is_some_and(|(a, b)| {
                                            match (
                                                a.parse::<u16>(),
                                                b.parse::<u16>(),
                                                pvid.parse::<u16>(),
                                            ) {
                                                (Ok(a), Ok(b), Ok(n)) => (a..=b).contains(&n),
                                                _ => false,
                                            }
                                        })
                                })
                            })
                            && v.get("current-untagged")
                                .or_else(|| v.get("untagged"))
                                .is_some_and(|members| {
                                    members.split([',', ';']).any(|name| name.trim() == port)
                                })
                    })
                {
                    findings.push(format!(
                        "{port}: PVID {pvid} has no observed untagged membership on {bridge}"
                    ));
                }
            }
        }
    }
    let mut probe = Vec::new();
    if opts.probe {
        let dst = opts.dst.ok_or("--probe requires --dst <IP>")?;
        let mut words = vec![
            "/ping".into(),
            format!("=address={dst}"),
            "=count=3".into(),
            "=interval=500ms".into(),
        ];
        if let Some(src) = opts.src {
            words.push(format!("=src-address={src}"));
        }
        probe = api.run(&words.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    output(
        json!({"schema_version":1,"observed":observed,"monitor":monitors,"inferred":findings,"unknown":unknown,"probe":probe,
        "confidence":"router snapshot","next_action":"Compare with frame evidence from mtcap doctor <pcap>."}),
        opts.json,
    );
    Ok(())
}
