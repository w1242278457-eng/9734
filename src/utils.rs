use dns_lookup::{lookup_addr, lookup_host};
use hbb_common::{bail, ResultType};
use sodiumoxide::crypto::sign;
use std::{
    env,
    net::{IpAddr, TcpStream},
    process, str,
    time::Duration,
};

const DEFAULT_HBBS_PORT: &str = "21116";
const DEFAULT_HBBR_PORT: &str = "21117";
const DEFAULT_HBBS_WS_PORT: &str = "21118";
const DEFAULT_HBBR_WS_PORT: &str = "21119";
const DEFAULT_API_PORT: &str = "21114";
const DEFAULT_NAT_TEST_PORT: &str = "21115";
const TCP_TIMEOUT_MS: u64 = 3000;

fn print_help() {
    println!(
        "Usage:
    rustdesk-utils [command]\n
Available Commands:
    genkeypair                                   Generate a new keypair
    validatekeypair [public key] [secret key]    Validate an existing keypair
    doctor <server-address> [--key <key>]        Diagnose server connection issues
    
Doctor Command:
    Checks if the RustDesk server is reachable and properly configured.
    - <server-address>: IP or hostname of your RustDesk server
    - --key <key>: Optional. Your RustDesk public key (from id_ed25519.pub)
    
Examples:
    rustdesk-utils doctor 192.168.1.100
    rustdesk-utils doctor myserver.example.com --key aBcDeFgHiJkLmNoP"
    );
    process::exit(0x0001);
}

fn error_then_help(msg: &str) {
    println!("ERROR: {msg}\n");
    print_help();
}

fn gen_keypair() {
    let (pk, sk) = sign::gen_keypair();
    let public_key = base64::encode(pk);
    let secret_key = base64::encode(sk);
    println!("Public Key:  {public_key}");
    println!("Secret Key:  {secret_key}");
}

fn validate_keypair(pk: &str, sk: &str) -> ResultType<()> {
    let sk1 = base64::decode(sk);
    if sk1.is_err() {
        bail!("Invalid secret key");
    }
    let sk1 = sk1.unwrap();

    let secret_key = sign::SecretKey::from_slice(sk1.as_slice());
    if secret_key.is_none() {
        bail!("Invalid Secret key");
    }
    let secret_key = secret_key.unwrap();

    let pk1 = base64::decode(pk);
    if pk1.is_err() {
        bail!("Invalid public key");
    }
    let pk1 = pk1.unwrap();

    let public_key = sign::PublicKey::from_slice(pk1.as_slice());
    if public_key.is_none() {
        bail!("Invalid Public key");
    }
    let public_key = public_key.unwrap();

    let random_data_to_test = b"This is meh.";
    let signed_data = sign::sign(random_data_to_test, &secret_key);
    let verified_data = sign::verify(&signed_data, &public_key);
    if verified_data.is_err() {
        bail!("Key pair is INVALID");
    }
    let verified_data = verified_data.unwrap();

    if random_data_to_test != &verified_data[..] {
        bail!("Key pair is INVALID");
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
enum PortCheckResult {
    Ok,
    ConnectionRefused,
    TimedOut,
    NetworkUnreachable,
    HostUnreachable,
    Other(String),
}

fn analyze_tcp_error(e: &std::io::Error) -> PortCheckResult {
    use std::io::ErrorKind::*;
    
    match e.kind() {
        ConnectionRefused => PortCheckResult::ConnectionRefused,
        TimedOut => PortCheckResult::TimedOut,
        _ => {
            let msg = e.to_string().to_lowercase();
            if msg.contains("network unreachable") {
                PortCheckResult::NetworkUnreachable
            } else if msg.contains("host unreachable") {
                PortCheckResult::HostUnreachable
            } else if msg.contains("timeout") || msg.contains("timed out") {
                PortCheckResult::TimedOut
            } else {
                PortCheckResult::Other(e.to_string())
            }
        }
    }
}

fn get_service_by_port(port: &str) -> (String, String, String) {
    match port {
        DEFAULT_HBBS_PORT => (
            "hbbs (Rendezvous Server)".to_string(),
            "ID注册服务".to_string(),
            "客户端无法获取ID、无法看到在线设备列表".to_string(),
        ),
        DEFAULT_HBBR_PORT => (
            "hbbr (Relay Server)".to_string(),
            "中继转发服务".to_string(),
            "直接连接失败时无法回退到中继模式".to_string(),
        ),
        DEFAULT_HBBS_WS_PORT => (
            "hbbs WebSocket".to_string(),
            "Web客户端支持".to_string(),
            "Web浏览器客户端无法连接".to_string(),
        ),
        DEFAULT_HBBR_WS_PORT => (
            "hbbr WebSocket".to_string(),
            "Web客户端中继".to_string(),
            "Web浏览器客户端无法使用中继".to_string(),
        ),
        DEFAULT_NAT_TEST_PORT => (
            "hbbs NAT Test".to_string(),
            "NAT类型检测".to_string(),
            "可能影响P2P直连成功率".to_string(),
        ),
        DEFAULT_API_PORT => (
            "API Server".to_string(),
            "管理API".to_string(),
            "无法使用API管理功能".to_string(),
        ),
        _ => (
            "Unknown".to_string(),
            "未知服务".to_string(),
            "未知影响".to_string(),
        ),
    }
}

fn get_port_hint(port: &str, result: &PortCheckResult) -> String {
    let (service_name, role, impact) = get_service_by_port(port);
    
    match result {
        PortCheckResult::ConnectionRefused => {
            format!(
                "[HINT] {} ({}) 端口 {} 连接被拒绝。\n       可能原因：\n       1. 服务未运行：检查 {} 进程是否启动\n       2. 服务绑定地址问题：确认服务监听在正确的网卡上\n       影响：{}",
                service_name, role, port,
                if port == DEFAULT_HBBS_PORT || port == DEFAULT_HBBS_WS_PORT || port == DEFAULT_NAT_TEST_PORT || port == DEFAULT_API_PORT { "hbbs" } else { "hbbr" },
                impact
            )
        }
        PortCheckResult::TimedOut => {
            format!(
                "[HINT] {} ({}) 端口 {} 连接超时。\n       可能原因：\n       1. 防火墙拦截：检查服务器防火墙和云平台安全组\n       2. 网络不通：确认客户端与服务器之间的网络连通性\n       3. 路由问题：检查路由表和网关设置\n       影响：{}",
                service_name, role, port, impact
            )
        }
        PortCheckResult::NetworkUnreachable => {
            format!(
                "[HINT] 网络不可达。\n       可能原因：\n       1. 客户端网络配置问题\n       2. VPN/代理设置影响\n       3. 服务器所在网络不可达"
            )
        }
        PortCheckResult::HostUnreachable => {
            format!(
                "[HINT] 主机不可达。\n       可能原因：\n       1. 服务器IP地址错误\n       2. 服务器已关机或网络断开\n       3. 中间网络设备故障"
            )
        }
        PortCheckResult::Other(msg) => {
            format!("[HINT] 连接错误：{}\n       请检查网络配置和服务状态", msg)
        }
        PortCheckResult::Ok => {
            format!("[OK] {} 正常运行", service_name)
        }
    }
}

fn doctor_tcp(address: std::net::IpAddr, port: &str, desc: &str) -> (String, bool, u128, PortCheckResult) {
    let start = std::time::Instant::now();
    let conn = format!("{address}:{port}");
    let result = match TcpStream::connect_timeout(
        &conn.parse().unwrap(),
        Duration::from_millis(TCP_TIMEOUT_MS),
    ) {
        Ok(_stream) => {
            let elapsed = std::time::Instant::now().duration_since(start);
            (format!("[PORT] TCP {} ({})", port, desc), true, elapsed.as_millis(), PortCheckResult::Ok)
        }
        Err(e) => {
            let elapsed = std::time::Instant::now().duration_since(start);
            let error_type = analyze_tcp_error(&e);
            let error_label = match &error_type {
                PortCheckResult::ConnectionRefused => "CONNECTION_REFUSED",
                PortCheckResult::TimedOut => "TIMED_OUT",
                PortCheckResult::NetworkUnreachable => "NETWORK_UNREACHABLE",
                PortCheckResult::HostUnreachable => "HOST_UNREACHABLE",
                PortCheckResult::Other(_) => "ERROR",
                PortCheckResult::Ok => "OK",
            };
            (format!("[PORT] TCP {} ({}) - {}: {}", port, desc, error_label, e), false, elapsed.as_millis(), error_type)
        }
    };
    result
}

fn format_key_preview(key: &str) -> String {
    if key.len() <= 20 {
        key.to_string()
    } else {
        format!("{}...{}", &key[..10], &key[key.len() - 5..])
    }
}

fn validate_key_format(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("Key is empty".to_string());
    }
    
    if key.len() < 32 {
        return Err(format!(
            "Key too short (expected ~43 chars for ed25519 pubkey, got {})",
            key.len()
        ));
    }
    
    match base64::decode(key) {
        Ok(bytes) => {
            if bytes.len() == 32 {
                Ok(())
            } else {
                Err(format!(
                    "Invalid key length after base64 decode (expected 32 bytes for ed25519 pubkey, got {})",
                    bytes.len()
                ))
            }
        }
        Err(e) => Err(format!("Invalid base64 encoding: {}", e)),
    }
}

#[derive(Debug, Clone)]
struct PortCheckDetail {
    port: String,
    desc: String,
    ok: bool,
    latency_ms: u128,
    result: PortCheckResult,
}

fn doctor_ip(server_ip_address: std::net::IpAddr, server_address: Option<&str>) -> (Vec<bool>, Vec<String>, Vec<PortCheckDetail>) {
    let mut results = Vec::new();
    let mut details = Vec::new();
    let mut port_details = Vec::new();
    
    details.push(format!("\n[INFO] Checking IP address: {}", server_ip_address));
    details.push(format!("[INFO]   - IPv4: {}", server_ip_address.is_ipv4()));
    details.push(format!("[INFO]   - IPv6: {}", server_ip_address.is_ipv6()));

    // reverse dns lookup
    match lookup_addr(&server_ip_address) {
        Ok(reverse) => {
            if let Some(server_address) = server_address {
                if reverse == server_address {
                    details.push(format!("[DNS] Reverse lookup: '{}' MATCHES server address", reverse));
                    results.push(true);
                } else {
                    details.push(format!(
                        "[DNS] Reverse lookup: '{}' DOESN'T MATCH server address '{}'",
                        reverse, server_address
                    ));
                    results.push(false);
                }
            } else {
                details.push(format!("[DNS] Reverse lookup: {}", reverse));
            }
        }
        Err(e) => {
            details.push(format!("[DNS] Reverse lookup failed: {}", e));
            results.push(false);
        }
    }

    // port check TCP (UDP is hard to check)
    let ports = [
        (DEFAULT_API_PORT, "API (optional)"),
        (DEFAULT_NAT_TEST_PORT, "hbbs NAT test"),
        (DEFAULT_HBBS_PORT, "hbbs (Rendezvous)"),
        (DEFAULT_HBBR_PORT, "hbbr (Relay TCP)"),
        (DEFAULT_HBBS_WS_PORT, "hbbs WebSocket"),
        (DEFAULT_HBBR_WS_PORT, "hbbr WebSocket"),
    ];

    details.push("\n[PORT] Checking TCP ports...".to_string());
    
    for (port, desc) in ports.iter() {
        let (msg, ok, latency, result) = doctor_tcp(server_ip_address, port, desc);
        if ok {
            details.push(format!("{}: OK ({}ms)", msg, latency));
        } else {
            details.push(format!("{}: FAILED", msg));
        }
        results.push(ok);
        port_details.push(PortCheckDetail {
            port: port.to_string(),
            desc: desc.to_string(),
            ok,
            latency_ms: latency,
            result,
        });
    }

    (results, details, port_details)
}

fn doctor(server_address_unclean: &str, key: Option<&str>) {
    let server_address3 = server_address_unclean.trim();
    let server_address2 = server_address3.to_lowercase();
    let server_address = server_address2.as_str();
    
    println!("========================================");
    println!("  RustDesk Server Diagnosis");
    println!("========================================");
    println!("[INFO] Target server: {}", server_address);
    
    // Key validation if provided
    if let Some(k) = key {
        println!("\n[KEY] Validating provided key...");
        println!("[KEY] Key preview: {}", format_key_preview(k));
        println!("[KEY] Key length: {} chars", k.len());
        
        match validate_key_format(k) {
            Ok(_) => {
                println!("[KEY] Format: VALID (ed25519 public key format)");
                println!("[KEY] 提示：密钥格式正确。请确保客户端配置的密钥与服务器完全一致。");
            }
            Err(e) => {
                println!("[KEY] Format: INVALID - {}", e);
                println!("[KEY] 排查建议：");
                println!("[KEY]   1. 确认使用的是 id_ed25519.pub 中的公钥，不是私钥");
                println!("[KEY]   2. 检查是否有多余的空格或换行符");
                println!("[KEY]   3. 确认密钥完整复制（通常约43个字符）");
            }
        }
    } else {
        println!("\n[KEY] No key provided for validation");
        println!("[KEY] 提示：使用 --key <your-key> 参数验证密钥格式");
    }

    // DNS resolution and port checks
    let ips: Vec<IpAddr> = if let Ok(server_ipaddr) = server_address.parse::<IpAddr>() {
        vec![server_ipaddr]
    } else {
        match lookup_host(server_address) {
            Ok(ips) => ips,
            Err(e) => {
                println!("\n========================================");
                println!("  问题诊断");
                println!("========================================");
                println!("[DNS] 域名解析失败: '{}' - {}", server_address, e);
                println!("\n[DNS] 排查建议：");
                println!("[DNS]   1. 检查域名是否正确");
                println!("[DNS]   2. 检查客户端DNS配置");
                println!("[DNS]   3. 尝试使用IP地址代替域名测试");
                println!("[DNS]   4. 检查是否有DNS缓存或代理影响");
                return;
            }
        }
    };

    println!("\n[DNS] Resolved {} IP address(es):", ips.len());
    for ip in &ips {
        println!("  - {}", ip);
    }

    let mut all_ok = true;
    let mut critical_ok = true;
    let mut failed_ports: Vec<(String, PortCheckDetail)> = Vec::new();
    
    for ip in &ips {
        let (results, details, port_details) = doctor_ip(*ip, if ips.len() > 1 { Some(server_address) } else { None });
        
        for d in details {
            println!("{}", d);
        }
        
        // Collect failed port details
        for pd in port_details {
            if !pd.ok {
                failed_ports.push((ip.to_string(), pd));
            }
        }
        
        // Check critical ports (hbbs=21116, hbbr=21117)
        // results[0] = DNS (if checked), results[1..] = ports
        // ports order: API(21114), NAT(21115), hbbs(21116), hbbr(21117), hbbs-ws(21118), hbbr-ws(21119)
        // If DNS was checked (results has extra element), adjust indices
        let port_start_idx = if results.len() > 6 { 1 } else { 0 };
        
        // hbbs is at index port_start_idx + 2
        // hbbr is at index port_start_idx + 3
        if results.len() > port_start_idx + 3 {
            if !results[port_start_idx + 2] {
                critical_ok = false;
            }
            if !results[port_start_idx + 3] {
                critical_ok = false;
            }
        }
        
        for r in &results {
            if !r {
                all_ok = false;
            }
        }
    }

    // Detailed diagnosis for failed ports
    if !failed_ports.is_empty() {
        println!("\n========================================");
        println!("  问题诊断");
        println!("========================================");
        
        let mut hbbs_failed = false;
        let mut hbbr_failed = false;
        
        for (ip, pd) in &failed_ports {
            if pd.port == DEFAULT_HBBS_PORT {
                hbbs_failed = true;
            }
            if pd.port == DEFAULT_HBBR_PORT {
                hbbr_failed = true;
            }
            
            println!("\n[问题] IP: {}, 端口: {} ({})", ip, pd.port, pd.desc);
            println!("[类型] {:?}", pd.result);
            println!("{}", get_port_hint(&pd.port, &pd.result));
        }
        
        // Summary of critical failures
        if hbbs_failed || hbbr_failed {
            println!("\n========================================");
            println!("  关键服务故障汇总");
            println!("========================================");
            
            if hbbs_failed {
                println!("\n[CRITICAL] hbbs (端口{}) 不可达", DEFAULT_HBBS_PORT);
                println!("[影响] 客户端无法注册ID、无法获取在线设备列表");
                println!("[排查顺序]");
                println!("  1. 检查hbbs进程是否运行: ps aux | grep hbbs");
                println!("  2. 检查端口监听: netstat -tulpn | grep {}", DEFAULT_HBBS_PORT);
                println!("  3. 检查服务器防火墙: iptables -L 或 ufw status");
                println!("  4. 检查云平台安全组/网络ACL");
                println!("  5. 验证服务绑定地址: 确保监听在 0.0.0.0 而非 127.0.0.1");
            }
            
            if hbbr_failed {
                println!("\n[CRITICAL] hbbr (端口{}) 不可达", DEFAULT_HBBR_PORT);
                println!("[影响] 直接连接失败时无法使用中继模式，远程桌面可能无法连接");
                println!("[排查顺序]");
                println!("  1. 检查hbbr进程是否运行: ps aux | grep hbbr");
                println!("  2. 检查端口监听: netstat -tulpn | grep {}", DEFAULT_HBBR_PORT);
                println!("  3. 检查服务器防火墙: 确保TCP端口 {} 开放", DEFAULT_HBBR_PORT);
                println!("  4. 检查云平台安全组: 入站规则需允许TCP端口 {}", DEFAULT_HBBR_PORT);
                println!("  5. 验证hbbs配置的relay地址是否正确 (启动参数 -r)");
            }
        }
    }

    // Summary
    println!("\n========================================");
    println!("  诊断总结");
    println!("========================================");
    
    if critical_ok {
        println!("[OK] 关键服务 (hbbs/hbbr) 端口可达");
    } else {
        println!("[FAIL] 部分关键服务不可达 - 请查看上方详细诊断");
    }
    
    if all_ok {
        println!("[OK] 所有检查通过");
    } else {
        println!("[WARN] 部分检查失败 - 请查看上方详细诊断");
    }
    
    println!("\n[下一步操作建议]");
    if !critical_ok {
        println!("  1. 首先修复关键服务端口问题（见上方诊断）");
        println!("  2. 检查服务日志: hbbs.log 和 hbbr.log");
        println!("  3. 验证客户端配置: ID服务器、中继服务器、密钥");
    } else if !all_ok {
        println!("  1. 关键服务正常，次要服务问题可能不影响核心功能");
        println!("  2. 如需Web客户端支持，请检查WebSocket端口 (21118, 21119)");
    } else {
        println!("  1. 服务端配置正常");
        println!("  2. 如仍有问题，请检查客户端配置:");
        println!("     - ID服务器地址和端口");
        println!("     - 中继服务器地址和端口");
        println!("     - 密钥是否与服务器一致");
    }
}

fn main() {
    let args: Vec<_> = env::args().collect();
    if args.len() <= 1 {
        print_help();
    }

    let command = args[1].to_lowercase();
    match command.as_str() {
        "genkeypair" => gen_keypair(),
        "validatekeypair" => {
            if args.len() <= 3 {
                error_then_help("You must supply both the public and the secret key");
            }
            let res = validate_keypair(args[2].as_str(), args[3].as_str());
            if let Err(e) = res {
                println!("{e}");
                process::exit(0x0001);
            }
            println!("Key pair is VALID");
        }
        "doctor" => {
            if args.len() <= 2 {
                error_then_help("You must supply the rustdesk-server address");
            }
            
            let server_addr = args[2].as_str();
            let mut key: Option<&str> = None;
            
            // Parse --key argument
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--key" | "-k" => {
                        if i + 1 < args.len() {
                            key = Some(args[i + 1].as_str());
                            i += 2;
                        } else {
                            error_then_help("--key requires a value");
                        }
                    }
                    other => {
                        error_then_help(&format!("Unknown argument: {}", other));
                    }
                }
            }
            
            doctor(server_addr, key);
        }
        _ => print_help(),
    }
}
