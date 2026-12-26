//! Throughput guard: every analyzer must stay roughly linear. Each case is ~1–2 MB of valid or
//! badly broken input; in release builds no analyzer may need more than 2 s for one of them
//! (a quadratic step turns that into minutes). Debug builds only report.
use logmind_core::analyzers;
use logmind_core::input::SourceFile;
use std::time::Instant;

fn rep(unit: &str, n: usize) -> String {
    unit.repeat(n)
}

#[test]
fn analyzers_stay_linear_on_large_inputs() {
    let n = 20_000;
    let mut json_ok = String::from("[");
    let mut json_bad = String::from("[");
    for i in 0..n {
        json_ok.push_str(&format!(
            "{}{{\"id\": {}, \"name\": \"item {}\", \"p\": \"C:\\\\x\"}}",
            if i > 0 { "," } else { "" },
            i,
            i
        ));
        json_bad.push_str(&format!(
            "{{'id': {} \"name\": True, \"p\": \"C:\\new\\x\",}}\n",
            i
        ));
    }
    json_ok.push(']');
    let cases: Vec<(&str, String)> = vec![
        ("ok.json", json_ok),
        ("bad.json", json_bad),
        ("appsettings.json", rep("{\n  // c\n  \"a\": 1,\n},\n", n)),
        ("ok.yaml", (0..n).map(|i| format!("k{}:\n  v: {}\n  l: [1, 2]\n", i, i)).collect()),
        ("bad.yaml", rep("a: [1, 2\n\tb: 'x\n- c: d: e\n", n)),
        ("dup.yaml", rep("a: 1\na: 2\n", n)),
        ("ok.xml", format!("<r>{}</r>", rep("<i a=\"1\">t &amp; u</i>\n", n))),
        ("bad.xml", rep("<a><b>x & y</a>\n", n)),
        ("web.config", format!("<configuration><appSettings>{}</appSettings></configuration>", (0..n).map(|i| format!("<add key=\"k{}\" value=\"v\" />\n", i % 50)).collect::<String>())),
        ("data.csv", format!("a,b,c\n{}", rep("1,\"x,y\",3\n4,5\n", n))),
        ("app.env", rep("API_KEY=abc\nexport X = 1\n=bad\n", n)),
        ("ok.toml", (0..n).map(|i| format!("[s{}]\nk = {}\n", i, i)).collect()),
        ("bad.toml", rep("[s\nk = = 1\n", n)),
        ("set.ini", rep("[s]\nk=v\nbad line\n", n)),
        ("x.reg", format!("Windows Registry Editor Version 5.00\n{}", rep("[HKLM\\Software\\X]\n\"P\"=\"C:\\a\\b\"\n\"D\"=dword:1\n", n))),
        ("x.bat", rep("if 1==1 (\n set X=1\n echo %X%\n goto :nope\n", n)),
        ("x.ps1", rep("Write-Host \"é\"\n$x = Get-Item C:\\x\n", n)),
        ("x.sh", rep("echo hi\r\nrm -rf $DIR/*\r\n", n)),
        ("x.py", rep("def f(a):\n    if a == None:\n        eval(a)\n    return b\n\n", n / 4)),
        ("x.js", rep("function f(a) { if (a == null) { eval(a); } return b }\n", n / 4)),
        ("x.md", rep("# T\n```\ncode\n```\n[l](x)\n", n)),
        ("app.log", (0..n * 4).map(|i| format!("2024-05-01 10:{:02}:{:02},{:03} {} worker-{} job {} failed: upstream timed out after {} ms\n", i / 60 % 60, i % 60, i % 1000, if i % 3 == 0 { "ERROR" } else { "INFO" }, i % 9, i, i % 900)).collect()),
        ("trace.log", rep("2024-05-01 10:00:00 ERROR boom\nTraceback (most recent call last):\n  File \"a.py\", line 1, in f\n    x()\nValueError: bad\n\tat a.B.c(B.java:1)\nCaused by: java.io.IOException: x\n", n / 2)),
        ("events.csv", format!("Level,Date and Time,Source,Event ID,Task Category\n{}", (0..n).map(|i| format!("Error,5/1/2024 10:{:02}:{:02} AM,Disk,7,None,\"The device, \\Device\\Harddisk0\\DR0, has a bad block.\"\n", i / 60 % 60, i % 60)).collect::<String>())),
        ("u_ex.log", format!("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken\n{}", (0..n).map(|i| format!("2024-05-01 10:{:02}:{:02} 1.1.1.1 GET /a{} - 443 - 2.2.2.2 UA {} 0 0 {}\n", i / 60 % 60, i % 60, i % 30, if i % 2 == 0 { 500 } else { 200 }, i % 9000)).collect::<String>())),
        ("hostile.txt", rep("\u{202e}\u{200b}\u{a0}x\r\n", n * 5)),
        ("requirements.txt", rep("flask\nrequests==2.0\n-e git+x\n", n)),
        ("package.json", format!("{{\"dependencies\": {{{}}}}}", (0..n).map(|i| format!("{}\"p{}\": \"*\"", if i > 0 { "," } else { "" }, i)).collect::<String>())),
    ];
    let release = !cfg!(debug_assertions);
    let mut slow = vec![];
    for (name, text) in &cases {
        let f = SourceFile::from_text(name, text, None);
        for a in analyzers::registry() {
            if !a.supports(&f) {
                continue;
            }
            let t = Instant::now();
            let found = a.analyze(&f).len();
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{:<18} {:<10} {:>9.1} ms {:>6} findings {:>8} KiB",
                name,
                a.id(),
                ms,
                found,
                text.len() / 1024
            );
            if release && ms > 2000.0 {
                slow.push(format!("{} / {}: {:.0} ms", name, a.id(), ms));
            }
        }
    }
    assert!(
        slow.is_empty(),
        "non-linear analyzers:\n{}",
        slow.join("\n")
    );
}
