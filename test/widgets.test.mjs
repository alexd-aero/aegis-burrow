// Home's widgets: the disks worth showing, and the weather read from Open-Meteo's answer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Widgets, disks, parsePlace, parseAlerts } from "../aegis/widgets.mjs";

test("disks: real filesystems once each, never tmpfs, snaps, docker or /boot", () => {
  const mounts = ["/dev/nvme0n1p2 / ext4 rw 0 0", "/dev/nvme0n1p1 /boot/firmware vfat rw 0 0", "tmpfs /run tmpfs rw 0 0",
    "/dev/loop3 /snap/core/1 squashfs ro 0 0", "/dev/nvme0n1p2 /var/lib/docker ext4 rw 0 0", "/dev/nvme0n1p2 /home/x/bind ext4 rw 0 0", "overlay /x overlay rw 0 0"].join("\n");
  const list = disks(mounts);
  assert.equal(list.length, 1, "the system disk, once");
  assert.equal(list[0].mount, "/");
  assert.ok(list[0].total > list[0].used);
});

test("this machine: memory, cores and a CPU reading after two samples", () => {
  const w = new Widgets();
  w.sample(); w.sample();
  const m = w.machine();
  assert.ok(m.mem.total > 0 && m.cores > 0 && m.uptime > 0);
  assert.equal(w.hist.length, 1);
  w.stop();
});

test("weather: Open-Meteo's answer becomes now, hours and days, kept 10 minutes per place", async () => {
  let asked = 0;
  const fetchImpl = async (url) => {
    asked++;
    assert.match(url, /latitude=64\.1466.*temperature_unit=fahrenheit/);
    return { ok: true, json: async () => ({ timezone: "Atlantic/Reykjavik",
      current: { time: "2026-11-19T17:00", temperature_2m: 35.6, apparent_temperature: 28, relative_humidity_2m: 81, weather_code: 3, is_day: 0, wind_speed_10m: 7 },
      hourly: { time: ["2026-11-19T16:00", "2026-11-19T17:00", "2026-11-19T18:00"], temperature_2m: [36, 35.6, 35], precipitation_probability: [70, 76, 71], weather_code: [61, 3, 3] },
      daily: { time: ["2026-11-19"], weather_code: [61], temperature_2m_max: [36], temperature_2m_min: [23], precipitation_probability_max: [76], sunrise: ["2026-11-19T10:08"], sunset: ["2026-11-19T16:16"] } }) };
  };
  const w = new Widgets({ fetchImpl });
  const x = await w.weather({ lat: 64.1466, lon: -21.9426, units: "f" });
  assert.equal(x.units, "f");
  assert.equal(x.now.temp, 35.6);
  assert.equal(x.hours[0].t, "2026-11-19T17:00", "the hours start now");
  assert.equal(x.days[0].hi, 36);
  await w.weather({ lat: 64.1466, lon: -21.9426, units: "f" });
  assert.equal(asked, 1, "the second ask is the kept answer");
  await assert.rejects(w.weather({ lat: 99, lon: 0 }), /Pick a place/);
});

test("places: a US state at the end narrows the search (gweather's way)", async () => {
  assert.deepEqual(parsePlace("Springfield, IL"), { city: "Springfield", state: "Illinois" });
  assert.deepEqual(parsePlace("peoria illinois"), { city: "peoria", state: "Illinois" });
  assert.deepEqual(parsePlace("London"), { city: "London", state: null });
  const asked = [];
  const fetchImpl = async (u) => { asked.push(u); return { ok: true, json: async () => ({ results: [
    { name: "Springfield", admin1: "Missouri", country: "United States", country_code: "US", latitude: 37.2, longitude: -93.3 },
    { name: "Springfield", admin1: "Illinois", country: "United States", country_code: "US", latitude: 39.8, longitude: -89.65 } ] }) }; };
  const w = new Widgets({ fetchImpl });
  const got = await w.geocode("Springfield, IL");
  assert.equal(got.length, 1); assert.equal(got[0].admin, "Illinois"); assert.equal(got[0].lat, 39.8);
  assert.match(asked[0], /name=Springfield&/); assert.match(asked[0], /countryCode=US/);
});

test("alerts: NWS warnings first, cancelled ones dropped, none asked for outside the US", async () => {
  const feature = (event, extra = {}) => ({ properties: { status: "Actual", messageType: "Alert", event, headline: `${event} for Sangamon`, areaDesc: "Sangamon, IL", expires: "2026-11-20T23:00:00Z", ...extra } });
  const geo = { features: [feature("Wind Advisory"), feature("Tornado Warning", { instruction: "TAKE COVER NOW!" }), feature("Flood Watch"), feature("Tornado Watch", { messageType: "Cancel" })] };
  const list = parseAlerts(geo);
  assert.deepEqual(list.map((a) => a.event), ["Tornado Warning", "Flood Watch", "Wind Advisory"]);
  assert.equal(list[0].level, "tornado"); assert.equal(list[0].instruction, "TAKE COVER NOW!");
  let calls = 0;
  const w = new Widgets({ fetchImpl: async () => { calls++; return { ok: true, status: 200, json: async () => geo }; } });
  const a = await w.alerts({ lat: 35.73, lon: -78.85 });
  assert.equal(a.supported, true); assert.equal(a.urgent, true); assert.equal(a.items.length, 3);
  await w.alerts({ lat: 35.73, lon: -78.85 });
  assert.equal(calls, 1, "kept a while");
  const far = await w.alerts({ lat: 51.5, lon: -0.12 });
  assert.equal(far.supported, false); assert.equal(calls, 1, "London: NWS isn't asked");
});
