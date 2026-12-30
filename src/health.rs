//! What the machine did in the last 24 hours, and its traffic in the last five minutes.
// shortcut: the history lives in RAM and starts over with the daemon, save it when somebody misses it
use std::collections::{BTreeMap, VecDeque};
use std::{fs, sync::{LazyLock, Mutex, MutexGuard}, thread, time::{Duration, Instant}};

static HEALTH: LazyLock<Mutex<Health>> = LazyLock::new(|| Mutex::new(Health::new()));

pub fn history() -> MutexGuard<'static, Health> {
    HEALTH.lock().unwrap()
}

/// Samples for as long as the daemon lives.
pub fn start() {
    thread::spawn(|| loop {
        history().sample();
        thread::sleep(Duration::from_secs(1));
    });
    // On its own: nft can take long, and nobody may wait for it with the history locked.
    thread::spawn(|| loop {
        let counters = crate::nft::opened().into_iter().flat_map(|[tcp, udp]| [("new/tcp".into(), tcp), ("new/udp".into(), udp)]).collect();
        history().calls(Reading { counters, ..Reading::default() });
        thread::sleep(Duration::from_secs(5));
    });
}

/// Call `sample` once a second. Then `series` gives the numbers for a chart.
pub struct Health {
    start: Instant,
    live: Track,
    calls: Track,
    day: Track,
}

#[derive(Clone, Copy)]
pub enum Span {
    /// 300 values, one a second: traffic, `cpu` and `memory`
    Live,
    /// 60 values, one every five seconds: `new/tcp` and `new/udp`, connections opened per second
    Calls,
    /// 1440 values, one a minute, everything
    Day,
}

impl Health {
    pub fn new() -> Self {
        Health { start: Instant::now(), live: Track::new(1.0, 300), calls: Track::new(5.0, 60), day: Track::new(60.0, 1440) }
    }

    pub fn sample(&mut self) {
        let now = self.start.elapsed().as_secs_f64();
        if self.live.due(now) {
            self.live.record(now, pulse());
        }
        if self.day.due(now) {
            self.day.record(now, machine());
        }
    }

    fn calls(&mut self, reading: Reading) {
        let now = self.start.elapsed().as_secs_f64();
        self.calls.record(now, reading);
    }

    /// Oldest value first, always the full length of the span. A moment without a sample is NaN, a hole in the chart.
    /// Names: `cpu`, `memory`, `disk` (%), `load/1`, `load/5`, `load/15`, `states`, `temp/<sensor>` (°C),
    /// `rx/<interface>`, `tx/<interface>` (bit/s), `rxp/<interface>`, `txp/<interface>` (packets/s).
    pub fn series(&self, span: Span, name: &str) -> Vec<f64> {
        let track = self.track(span);
        let ring = track.rings.get(name);
        let mut values = vec![f64::NAN; track.length - ring.map_or(0, VecDeque::len)];
        values.extend(ring.into_iter().flatten());
        values
    }

    /// The newest value, if the last sample had one.
    pub fn last(&self, span: Span, name: &str) -> Option<f64> {
        self.track(span).rings.get(name)?.back().copied().filter(|v| v.is_finite())
    }

    /// What follows `prefix` in the known names: `names(Span::Day, "temp/")` lists the sensors, `"rx/"` the interfaces.
    pub fn names(&self, span: Span, prefix: &str) -> Vec<&str> {
        self.track(span).rings.keys().filter_map(|name| name.strip_prefix(prefix)).collect()
    }

    fn track(&self, span: Span) -> &Track {
        match span {
            Span::Live => &self.live,
            Span::Calls => &self.calls,
            Span::Day => &self.day,
        }
    }
}

/// One reading: values that stand on their own, and counters that only mean something next to the previous reading.
#[derive(Default)]
struct Reading {
    values: BTreeMap<String, f64>,
    counters: BTreeMap<String, u64>,
}

/// Fixed-size rings that share one clock.
struct Track {
    every: f64,
    length: usize,
    last: Option<(f64, BTreeMap<String, u64>)>,
    rings: BTreeMap<String, VecDeque<f64>>,
}

/// More names than any firewall has. Interfaces that come and go under new names must not eat the memory.
const NAMES: usize = 512;

impl Track {
    fn new(every: f64, length: usize) -> Self {
        Track { every, length, last: None, rings: BTreeMap::new() }
    }

    fn due(&self, now: f64) -> bool {
        self.last.as_ref().is_none_or(|(then, _)| now - then >= self.every - 0.5)
    }

    fn record(&mut self, now: f64, Reading { mut values, counters }: Reading) {
        let (then, before) = self.last.take().unwrap_or((now - self.every, BTreeMap::new()));
        let passed = now - then;
        for (name, count) in &counters {
            // New, or smaller than before: the interface was reset or replaced, so the difference says nothing
            if let Some(more) = before.get(name).and_then(|old| count.checked_sub(*old)) {
                values.insert(name.clone(), more as f64 / passed);
            }
        }
        if let (Some(busy), Some(idle)) = (values.remove("cpu/busy"), values.remove("cpu/idle")) {
            values.insert("cpu".into(), busy / (busy + idle) * 100.0);
        }
        // Late is not lost: the skipped moments stay in the chart as a hole
        let steps = ((passed / self.every).round() as usize).clamp(1, self.length);
        for name in values.keys().chain(counters.keys()).filter(|name| !name.starts_with("cpu/")) {
            if !self.rings.contains_key(name) && self.rings.len() < NAMES {
                self.rings.insert(name.clone(), VecDeque::with_capacity(self.length));
            }
        }
        for (name, ring) in &mut self.rings {
            for step in 1..=steps {
                if ring.len() == self.length {
                    ring.pop_front();
                }
                ring.push_back(if step == steps { values.get(name).copied().unwrap_or(f64::NAN) } else { f64::NAN });
            }
        }
        // Gone for a whole span
        self.rings.retain(|name, ring| counters.contains_key(name) || ring.iter().any(|v| v.is_finite()));
        self.last = Some((now, counters));
    }
}

/// Lossy, because an interface or a sensor may carry any bytes in its name. No file, no text.
pub fn read(path: &str) -> String {
    fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default()
}

fn number(text: &str) -> Option<f64> {
    text.trim().parse().ok().filter(|v: &f64| v.is_finite())
}

/// /proc/net/dev: bits and packets of every interface but loopback.
fn traffic(text: &str) -> Reading {
    let mut reading = Reading::default();
    for (name, rest) in text.lines().filter_map(|line| line.split_once(':')) {
        let (name, cells) = (name.trim(), rest.split_whitespace().map(|n| n.parse::<u64>()).collect::<Result<Vec<_>, _>>());
        let Ok(cells) = cells else { continue };
        if name == "lo" || cells.len() < 10 {
            continue;
        }
        for (key, count) in [("rx", cells[0].saturating_mul(8)), ("rxp", cells[1]), ("tx", cells[8].saturating_mul(8)), ("txp", cells[9])] {
            reading.counters.insert(format!("{key}/{name}"), count);
        }
    }
    reading
}

/// What is cheap enough for every second.
fn pulse() -> Reading {
    let mut reading = traffic(&read("/proc/net/dev"));
    if let Some((busy, idle)) = processor(&read("/proc/stat")) {
        reading.counters.insert("cpu/busy".into(), busy);
        reading.counters.insert("cpu/idle".into(), idle);
    }
    reading.values.extend(memory(&read("/proc/meminfo")).map(|(used, whole)| ("memory".into(), used / whole * 100.0)));
    reading
}

fn machine() -> Reading {
    let mut reading = pulse();
    let values = &mut reading.values;
    values.extend(disk().map(|(used, whole)| ("disk".into(), used / whole * 100.0)));
    values.extend(number(&read("/proc/sys/net/netfilter/nf_conntrack_count")).map(|v| ("states".into(), v)));
    for (minutes, text) in [1, 5, 15].iter().zip(read("/proc/loadavg").split_whitespace()) {
        values.extend(number(text).map(|v| (format!("load/{minutes}"), v)));
    }
    temperatures("/sys/class/hwmon", values);
    reading
}

/// Time spent working and time spent waiting, from the first line of /proc/stat.
fn processor(text: &str) -> Option<(u64, u64)> {
    let cells: Vec<u64> = text.lines().next()?.strip_prefix("cpu ")?.split_whitespace().map_while(|n| n.parse().ok()).collect();
    // user nice system idle iowait irq softirq steal. Guest time is already in user.
    let &[user, nice, system, idle, iowait, irq, softirq, steal, ..] = &cells[..] else { return None };
    Some((user + nice + system + irq + softirq + steal, idle + iowait))
}

/// Bytes in use and bytes in all, from /proc/meminfo.
pub fn memory(text: &str) -> Option<(f64, f64)> {
    let field = |name: &str| number(text.lines().find_map(|l| l.strip_prefix(name))?.trim_end_matches("kB"));
    let (total, free) = (field("MemTotal:")?, field("MemAvailable:")?);
    (total > 0.0).then(|| ((total - free).clamp(0.0, total) * 1024.0, total * 1024.0))
}

/// With less free disk than this the old alerts go and every page says it: the config has to be saved.
pub const ROOM: f64 = 200e6;

/// Bytes in use and bytes in all on /, counted like df does.
pub fn disk() -> Option<(f64, f64)> {
    // SAFETY: statvfs is plain numbers, so zeroes are valid, and the path is a C string
    let s = unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(c"/".as_ptr(), &mut s) == 0).then_some(s)?
    };
    let used = s.f_blocks.saturating_sub(s.f_bfree) as f64 * s.f_frsize as f64;
    let whole = used + s.f_bavail as f64 * s.f_frsize as f64;
    (whole > 0.0).then_some((used, whole))
}

fn temperatures(root: &str, values: &mut BTreeMap<String, f64>) {
    let list = |path: &str| {
        let mut names: Vec<_> = fs::read_dir(path).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
        names.sort();
        names
    };
    for chip in list(root) {
        let dir = format!("{root}/{chip}");
        for file in list(&dir) {
            let Some(sensor) = file.strip_prefix("temp").and_then(|f| f.strip_suffix("_input")) else { continue };
            // A broken sensor reports an error or something like -128 or 255 degrees
            let Some(value) = number(&read(&format!("{dir}/{file}"))).map(|v| v / 1000.0).filter(|v| (-60.0..=200.0).contains(v)) else { continue };
            let label = read(&format!("{dir}/temp{sensor}_label"));
            let label = if label.trim().is_empty() { sensor } else { label.trim() };
            let mut name = format!("temp/{} {label}", read(&format!("{dir}/name")).trim());
            if values.contains_key(&name) {
                name = format!("{name} ({chip})");
            }
            values.insert(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "Inter-|   Receive  |  Transmit\n face |bytes    packets errs|bytes\n    lo: 9 9 0 0 0 0 0 0 9 9 0 0 0 0 0 0\n";

    fn net(bytes: u64) -> Reading {
        traffic(&format!("{HEAD}  wan0:{bytes} {bytes} 0 0 0 0 0 0 0 7 0 0 0 0 0 0\n"))
    }

    fn seen(track: &Track, name: &str) -> Vec<Option<f64>> {
        track.rings[name].iter().map(|v| v.is_finite().then_some(*v)).collect()
    }

    #[test]
    fn counters_become_rates_without_spikes() {
        let mut live = Track::new(1.0, 300);
        let gone = Reading::default;
        let steps = [(0.0, net(0)), (1.0, net(1000)), (2.0, net(10)), (3.0, net(1010)), (4.0, gone()), (5.0, net(9_000_000)), (6.0, net(9_001_000)), (10.0, net(9_005_000))];
        for (now, reading) in steps {
            live.record(now, reading);
        }
        let full = Some(8000.0);
        // start, rate, reset, rate, gone, back, rate, three seconds missed, average
        assert_eq!(seen(&live, "rx/wan0"), [None, full, None, full, None, None, full, None, None, None, full]);
        assert_eq!(seen(&live, "rxp/wan0")[1], Some(1000.0));
        assert_eq!(seen(&live, "tx/wan0")[1], Some(0.0));
        assert!(!live.rings.contains_key("rx/lo"));
        assert!(!live.due(10.3) && live.due(10.9) && live.due(11.0));
    }

    #[test]
    fn memory_stays_bounded() {
        let mut live = Track::new(1.0, 300);
        for i in 0..3000u64 {
            let mut reading = net(i);
            // An interface with a new name every second
            reading.counters.insert(format!("rx/veth{}", i / 2), i);
            live.record(i as f64, reading);
        }
        assert!(live.rings.len() <= NAMES && live.rings.values().all(|r| r.len() <= 300 && r.capacity() < 400));
        assert!(live.rings.contains_key("rx/wan0"));
        live.record(1e9, net(1));
        assert_eq!(live.rings.len(), 4, "whatever is gone for a whole span is dropped");
        live.record(f64::MAX, net(2));
    }

    #[test]
    fn a_late_clock_makes_no_holes() {
        let (mut live, mut day) = (Track::new(1.0, 300), Track::new(60.0, 1440));
        for i in 0..7200 {
            // One second of sleep takes a little longer, never the same
            let now = f64::from(i) * 1.01 + f64::from(i * 7 % 10) / 40.0;
            for track in [&mut live, &mut day] {
                if track.due(now) {
                    track.record(now, net((now * 125_000.0) as u64));
                }
            }
        }
        assert_eq!((live.rings["rx/wan0"].len(), day.rings["rx/wan0"].len()), (300, 121));
        for ring in [&live.rings["rx/wan0"], &day.rings["rx/wan0"]] {
            assert!(ring.iter().skip(1).all(|v| (v - 1e6).abs() < 100.0), "{ring:?}");
        }
    }

    #[test]
    fn empty_history_is_full_length() {
        let health = Health::new();
        assert_eq!(health.series(Span::Live, "rx/none").len(), 300);
        assert!(health.series(Span::Day, "cpu").iter().all(|v| v.is_nan()));
        assert!(health.names(Span::Live, "rx/").is_empty());
    }

    #[test]
    fn this_machine_answers() {
        let mut health = Health::new();
        health.sample();
        health.sample();
        let last = |name: &str| *health.series(Span::Day, name).last().unwrap();
        assert!((0.0..=100.0).contains(&last("memory")) && (0.0..=100.0).contains(&last("disk")) && last("load/1") >= 0.0);
        assert_eq!(health.day.rings["memory"].len(), 1, "a second call in the same moment is ignored");
    }

    #[test]
    fn processor_share() {
        let mut day = Track::new(60.0, 1440);
        for (i, text) in ["cpu  100 0 0 900 0 0 0 0 50 0\ncpu0 1", "cpu  130 0 20 940 10 0 0 0 60 0\n", "cpu  1 0 0 1 0 0 0 0 0 0\n"].iter().enumerate() {
            let (busy, idle) = processor(text).unwrap();
            day.record(i as f64 * 60.0, Reading { counters: [("cpu/busy".into(), busy), ("cpu/idle".into(), idle)].into(), ..Default::default() });
        }
        assert_eq!(seen(&day, "cpu"), [Some(50.0), None]);
        assert_eq!(day.rings.len(), 1);
    }

    #[test]
    fn garbage_is_not_a_number() {
        for text in ["", "\n", "cpu", "cpu \n", "cpu  1 2 3", "cpu  -1 a b c d e f g", "intr 1 2 3 4 5 6 7 8 9"] {
            assert_eq!(processor(text), None);
        }
        for text in ["", "MemTotal:", "MemTotal: 0 kB\nMemAvailable: 0 kB", "MemTotal: NaN kB\nMemAvailable: 1 kB", "MemTotal: 5 kB"] {
            assert_eq!(memory(text), None);
        }
        assert_eq!(memory("MemTotal:  8000 kB\nMemFree: 1 kB\nMemAvailable:  2000 kB\n"), Some((6000.0 * 1024.0, 8000.0 * 1024.0)));
        for text in ["", ":", "a:b", "wan0: 1 2 3", "wan0: 1 2 x 4 5 6 7 8 9 10", "wan0: 99999999999999999999 1 1 1 1 1 1 1 1 1", "wan0: -1 1 1 1 1 1 1 1 1 1"] {
            assert!(traffic(text).counters.is_empty(), "{text}");
        }
        assert_eq!(traffic(&format!("w: {0} 1 1 1 1 1 1 1 {0} 1", u64::MAX)).counters["rx/w"], u64::MAX);
    }

    #[test]
    fn sensors() {
        let root = std::env::temp_dir().join(format!("slopwall-health-{}", std::process::id()));
        for (chip, file, text) in [("hwmon0", "name", "coretemp\n"), ("hwmon0", "temp1_input", "41000\n"), ("hwmon0", "temp1_label", "Core 0\n"), ("hwmon0", "temp2_input", "-128000"), ("hwmon0", "temp3_input", ""),
            ("hwmon0", "temp4_input", "NaN"), ("hwmon0", "tempo_input_x", "1"), ("hwmon1", "name", "coretemp"), ("hwmon1", "temp1_input", "52500"), ("hwmon1", "temp1_label", "Core 0"), ("hwmon2", "temp7_input", "30000")] {
            fs::create_dir_all(root.join(chip)).unwrap();
            fs::write(root.join(chip).join(file), text).unwrap();
        }
        let mut values = BTreeMap::new();
        temperatures(root.to_str().unwrap(), &mut values);
        temperatures("/nowhere", &mut values);
        fs::remove_dir_all(&root).unwrap();
        let expected = [("temp/ 7", 30.0), ("temp/coretemp Core 0", 41.0), ("temp/coretemp Core 0 (hwmon1)", 52.5)];
        assert_eq!(values.into_iter().collect::<Vec<_>>(), expected.map(|(k, v)| (k.to_string(), v)));
    }
}
