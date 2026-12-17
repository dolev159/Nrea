const ANDROID = "http://schemas.android.com/apk/res/android";
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const components = new Set(["activity", "activity-alias", "provider", "receiver", "service"]);
const flags = new Map([
  ["debuggable", "debuggable"],
  ["allowBackup", "allow_backup"],
  ["usesCleartextTraffic", "uses_cleartext_traffic"]
]);

export class BundleManifestError extends Error {}

function requireValue(condition) {
  if (!condition) throw new BundleManifestError("malformed or unsupported base manifest protobuf");
}

function* fields(bytes, budget) {
  let offset = 0;
  function uint32() {
    let value = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      requireValue(offset < bytes.length);
      const octet = bytes[offset++];
      requireValue(shift < 28 || octet <= 15);
      value += (octet & 127) * 2 ** shift;
      if (octet < 128) return value;
    }
    throw new BundleManifestError("invalid protobuf integer");
  }
  while (offset < bytes.length) {
    requireValue(--budget.fields >= 0);
    const tag = uint32();
    const number = tag >>> 3;
    const wire = tag & 7;
    requireValue(number !== 0);
    if (wire === 0) {
      yield [number, uint32()];
    } else {
      requireValue(wire === 2 || wire === 1 || wire === 5);
      const length = wire === 2 ? uint32() : wire === 1 ? 8 : 4;
      requireValue(length <= bytes.length - offset);
      yield [number, wire === 2 ? bytes.subarray(offset, offset + length) : null];
      offset += length;
    }
  }
}

function message(value) {
  requireValue(Buffer.isBuffer(value));
  return value;
}

function text(value) {
  requireValue(message(value).length <= 4096);
  try {
    return decoder.decode(value);
  } catch {
    throw new BundleManifestError("invalid protobuf UTF-8");
  }
}

function onlyField(bytes, expected, budget) {
  const entries = fields(message(bytes), budget);
  const first = entries.next().value;
  requireValue(first?.[0] === expected && entries.next().done);
  return first[1];
}

function booleanValue(attribute, budget) {
  let value;
  if (attribute[6] !== undefined) {
    const primitive = onlyField(attribute[6], 7, budget);
    const bit = onlyField(primitive, 8, budget);
    requireValue(bit === 0 || bit === 1);
    value = bit === 1;
  }
  if (attribute[3] !== undefined) {
    const raw = text(attribute[3]);
    requireValue(raw === "true" || raw === "false");
    requireValue(value === undefined || value === (raw === "true"));
    value = raw === "true";
  }
  requireValue(value !== undefined);
  return value;
}

function attributes(records, budget) {
  const result = new Map();
  for (const record of records) {
    const attribute = [];
    for (const [field, value] of fields(record, budget)) {
      if (field > 6) continue;
      requireValue(attribute[field] === undefined);
      attribute[field] = value;
    }
    const name = text(attribute[2]);
    const namespace = attribute[1] === undefined ? "" : text(attribute[1]);
    if (namespace !== (name === "package" ? "" : ANDROID)) continue;
    requireValue(!result.has(name));
    result.set(name, attribute);
  }
  return result;
}

export function parseBundleManifest(bytes) {
  const budget = { fields: 100000, nodes: 10000 };
  const result = {
    format: "protobuf-xml", package: null, debuggable: null, allow_backup: null,
    uses_cleartext_traffic: null, exported_components: [], exported_components_truncated: false
  };
  let applicationSeen = false;

  function visit(node, depth, parent) {
    requireValue(depth <= 32 && --budget.nodes >= 0);
    let element;
    let isText = false;
    for (const [field, value] of fields(node, budget)) {
      if (field === 1 || field === 2) {
        requireValue(!element && !isText);
        if (field === 1) element = message(value);
        else {
          message(value);
          isText = true;
        }
      }
    }
    if (isText && depth > 0) return;
    let tag;
    let namespace;
    const records = [];
    const children = [];
    for (const [field, value] of fields(message(element), budget)) {
      if (field === 2) {
        requireValue(namespace === undefined);
        namespace = text(value);
      } else if (field === 3) {
        requireValue(tag === undefined);
        tag = text(value);
      } else if (field === 4) {
        requireValue(records.length < 1024);
        records.push(message(value));
      } else if (field === 5) {
        requireValue(children.length < budget.nodes);
        children.push(message(value));
      }
    }
    requireValue(tag && !namespace);
    const attrs = attributes(records, budget);
    if (depth === 0) {
      requireValue(tag === "manifest");
      const packageName = text(attrs.get("package")?.[3]);
      requireValue(/^[A-Za-z0-9_.]+$/.test(packageName) && packageName.length <= 255);
      result.package = packageName;
    } else if (tag === "application") {
      requireValue(depth === 1 && !applicationSeen);
      applicationSeen = true;
      for (const [name, key] of flags) {
        if (attrs.has(name)) result[key] = booleanValue(attrs.get(name), budget);
      }
    } else if (components.has(tag)) {
      requireValue(depth === 2 && parent === "application");
      if (attrs.has("exported") && booleanValue(attrs.get("exported"), budget)) {
        const raw = attrs.get("name")?.[3];
        const name = raw ? text(raw).replace(/[\x00-\x1f\x7f]/g, "?").slice(0, 160) : "(unnamed)";
        if (result.exported_components.length < 64) result.exported_components.push({ type: tag, name });
        else result.exported_components_truncated = true;
      }
    }
    for (const child of children) visit(child, depth + 1, tag);
  }

  visit(bytes, 0, null);
  requireValue(applicationSeen);
  return result;
}
