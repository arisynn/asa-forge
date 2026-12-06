-- Original Clean-Room Asa Forge Sandbox Simulation (Lua 5.4)
-- Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
-- SPDX-License-Identifier: MPL-2.0

local CATALOG = {
  forge_shard     = { name = "Forge Shard",     max_stack = 20 },
  obsidian_ingot  = { name = "Obsidian Ingot",  max_stack = 10 },
  aether_core     = { name = "Aether Core",     max_stack = 5  },
  violet_crystal  = { name = "Violet Crystal",  max_stack = 10 },
  plasma_cell     = { name = "Plasma Cell",     max_stack = 10 },
  chrono_dust     = { name = "Chrono Dust",     max_stack = 20 },
  ration_pack     = { name = "Ration Pack",     max_stack = 10 },
  purified_water  = { name = "Purified Water",  max_stack = 10 },
  nano_bandage    = { name = "Nano Bandage",    max_stack = 10 },
  forge_blade     = { name = "Forge Blade",     max_stack = 1  },
  aether_shield   = { name = "Aether Shield",   max_stack = 1  },
  flux_capacitor  = { name = "Flux Capacitor",  max_stack = 2  }
}

local RECIPES = {
  forge_blade    = { out = "forge_blade",    qty = 1, req = { obsidian_ingot = 2, aether_core = 1 } },
  aether_shield  = { out = "aether_shield",  qty = 1, req = { obsidian_ingot = 2, violet_crystal = 1 } },
  flux_capacitor = { out = "flux_capacitor", qty = 1, req = { plasma_cell = 2, forge_shard = 3 } },
  nano_bandage   = { out = "nano_bandage",   qty = 2, req = { ration_pack = 1, purified_water = 1 } }
}

SIM = {
  max_slots = 20,
  slots = {},
  stats = {
    health = 100.0,
    stamina = 100.0,
    hunger = 100.0,
    thirst = 100.0,
    auto_regen = false
  },
  sim_speed = 1.0,
  sim_time = 0.0,
  spawn_count = 0,
  craft_count = 0,
  tx_commits = 0,
  tx_rollbacks = 0,
  module_scripts_loaded = {},
  last_event = "Simulation initialized"
}

local function clone_slots(src)
  local dst = {}
  for i = 1, #src do
    dst[i] = { id = src[i].id, qty = src[i].qty }
  end
  return dst
end

local function clamp(v, lo, hi)
  if v < lo then return lo end
  if v > hi then return hi end
  return v
end

local function parse_str(json, key)
  if type(json) ~= "string" then return nil end
  return string.match(json, '"' .. key .. '"%s*:%s*"([^"]*)"')
end

local function parse_num(json, key)
  if type(json) ~= "string" then return nil end
  local v = string.match(json, '"' .. key .. '"%s*:%s*(-?%d+%.?%d*)')
  return v and tonumber(v) or nil
end

local function parse_bool(json, key)
  if type(json) ~= "string" then return nil end
  local v = string.match(json, '"' .. key .. '"%s*:%s*(true|false)')
  if v == "true" then return true end
  if v == "false" then return false end
  return nil
end

local function add_item_tx(item_id, qty)
  local def = CATALOG[item_id]
  if not def then return false, "unknown_item" end
  qty = math.floor(tonumber(qty) or 1)
  if qty <= 0 or qty > 99 then return false, "invalid_qty" end

  local snapshot = clone_slots(SIM.slots)
  local remaining = qty

  for i = 1, #SIM.slots do
    local s = SIM.slots[i]
    if s.id == item_id and s.qty < def.max_stack then
      local add = math.min(remaining, def.max_stack - s.qty)
      s.qty = s.qty + add
      remaining = remaining - add
      if remaining == 0 then break end
    end
  end

  while remaining > 0 do
    if #SIM.slots >= SIM.max_slots then
      SIM.slots = snapshot
      SIM.tx_rollbacks = SIM.tx_rollbacks + 1
      return false, "inventory_full_rolled_back"
    end
    local put = math.min(remaining, def.max_stack)
    SIM.slots[#SIM.slots + 1] = { id = item_id, qty = put }
    remaining = remaining - put
  end

  SIM.tx_commits = SIM.tx_commits + 1
  return true, "ok"
end

local function count_item(item_id)
  local total = 0
  for i = 1, #SIM.slots do
    if SIM.slots[i].id == item_id then total = total + SIM.slots[i].qty end
  end
  return total
end

local function remove_item_raw(item_id, qty)
  local remaining = qty
  local i = #SIM.slots
  while i >= 1 and remaining > 0 do
    local s = SIM.slots[i]
    if s.id == item_id then
      local take = math.min(remaining, s.qty)
      s.qty = s.qty - take
      remaining = remaining - take
      if s.qty <= 0 then table.remove(SIM.slots, i) end
    end
    i = i - 1
  end
  return remaining == 0
end

local function craft_tx(recipe_id)
  local r = RECIPES[recipe_id]
  if not r then return false, "unknown_recipe" end
  local snapshot = clone_slots(SIM.slots)

  for req_id, req_qty in pairs(r.req) do
    if count_item(req_id) < req_qty then
      SIM.tx_rollbacks = SIM.tx_rollbacks + 1
      return false, "missing_" .. req_id
    end
  end
  for req_id, req_qty in pairs(r.req) do
    remove_item_raw(req_id, req_qty)
  end
  local ok, reason = add_item_tx(r.out, r.qty)
  if not ok then
    SIM.slots = snapshot
    return false, reason
  end
  SIM.craft_count = SIM.craft_count + 1
  return true, r.out
end

-- Seed starter materials
add_item_tx("obsidian_ingot", 2)
add_item_tx("aether_core", 1)
add_item_tx("ration_pack", 2)

function sim_step(dt)
  local scaled = (tonumber(dt) or 0.016) * SIM.sim_speed
  SIM.sim_time = SIM.sim_time + scaled
  if SIM.stats.auto_regen then
    SIM.stats.health = clamp(SIM.stats.health + 4.0 * scaled, 0, 100)
    SIM.stats.stamina = clamp(SIM.stats.stamina + 6.0 * scaled, 0, 100)
    SIM.stats.hunger = clamp(SIM.stats.hunger + 3.0 * scaled, 0, 100)
    SIM.stats.thirst = clamp(SIM.stats.thirst + 3.0 * scaled, 0, 100)
  else
    SIM.stats.hunger = clamp(SIM.stats.hunger - 0.35 * scaled, 0, 100)
    SIM.stats.thirst = clamp(SIM.stats.thirst - 0.45 * scaled, 0, 100)
    SIM.stats.stamina = clamp(SIM.stats.stamina + 1.2 * scaled, 0, 100)
  end
end

function asa_register_module_hook(mod_id, label)
  SIM.module_scripts_loaded[mod_id] = label or "loaded"
  SIM.last_event = "Lua hook loaded: " .. tostring(mod_id)
end

function asa_dispatch(module_id, cmd, payload)
  if cmd == "sim.spawn_item" then
    local item_id = parse_str(payload, "item") or parse_str(payload, "value") or "forge_shard"
    local qty = parse_num(payload, "qty") or 1
    local ok, reason = add_item_tx(item_id, qty)
    if ok then
      SIM.spawn_count = SIM.spawn_count + 1
      SIM.last_event = "Spawned " .. tostring(qty) .. "x " .. item_id
      return '{"ok":true,"item":"' .. item_id .. '","slots":' .. tostring(#SIM.slots) .. '}'
    end
    SIM.last_event = "Spawn failed: " .. tostring(reason)
    return '{"ok":false,"reason":"' .. tostring(reason) .. '"}'

  elseif cmd == "sim.inventory_tx" then
    local op = parse_str(payload, "op") or "add_pack"
    if op == "clear" then
      SIM.slots = {}
      SIM.tx_commits = SIM.tx_commits + 1
      SIM.last_event = "Inventory cleared (tx commit)"
      return '{"ok":true,"slots":0}'
    end
    local qty = parse_num(payload, "value") or 3
    local ok, reason = add_item_tx("forge_shard", qty)
    SIM.last_event = ok and ("TX +" .. tostring(qty) .. " forge_shard") or ("TX rollback: " .. tostring(reason))
    return '{"ok":' .. tostring(ok) .. ',"slots":' .. tostring(#SIM.slots) .. ',"rollbacks":' .. tostring(SIM.tx_rollbacks) .. '}'

  elseif cmd == "sim.set_stat" then
    local stat = parse_str(payload, "stat") or "health"
    local bval = parse_bool(payload, "value")
    local nval = parse_num(payload, "value")
    if stat == "auto_regen" and bval ~= nil then
      SIM.stats.auto_regen = bval
      SIM.last_event = "AutoRegen=" .. tostring(bval)
      return '{"ok":true,"auto_regen":' .. tostring(bval) .. '}'
    elseif stat == "restore_all" then
      SIM.stats.health = 100; SIM.stats.stamina = 100; SIM.stats.hunger = 100; SIM.stats.thirst = 100
      SIM.last_event = "All vitality stats restored to 100"
      return '{"ok":true,"restored":true}'
    elseif SIM.stats[stat] ~= nil and nval ~= nil then
      SIM.stats[stat] = clamp(nval, 0, 100)
      SIM.last_event = stat .. " -> " .. tostring(math.floor(SIM.stats[stat]))
      return '{"ok":true,"stat":"' .. stat .. '","value":' .. tostring(SIM.stats[stat]) .. '}'
    end
    return '{"ok":false,"reason":"invalid_stat"}'

  elseif cmd == "sim.craft_item" then
    local recipe = parse_str(payload, "recipe") or parse_str(payload, "value") or "forge_blade"
    local ok, res = craft_tx(recipe)
    SIM.last_event = ok and ("Crafted " .. tostring(res)) or ("Craft rollback: " .. tostring(res))
    return '{"ok":' .. tostring(ok) .. ',"result":"' .. tostring(res) .. '","crafted":' .. tostring(SIM.craft_count) .. '}'

  elseif cmd == "sim.set_speed" then
    local spd = parse_num(payload, "value") or parse_num(payload, "speed") or 1.0
    SIM.sim_speed = clamp(spd, 0.25, 4.0)
    SIM.last_event = string.format("Sim speed %.2fx", SIM.sim_speed)
    return string.format('{"ok":true,"speed":%.2f}', SIM.sim_speed)

  elseif cmd == "sim.get_state" then
    return sim_summary_text()
  end

  return '{"ok":false,"reason":"unknown_command"}'
end

function sim_summary_text()
  local inv_parts = {}
  for i = 1, math.min(#SIM.slots, 6) do
    inv_parts[#inv_parts + 1] = SIM.slots[i].id .. "x" .. tostring(SIM.slots[i].qty)
  end
  local lua_hooks = 0
  for _ in pairs(SIM.module_scripts_loaded) do lua_hooks = lua_hooks + 1 end
  return string.format(
    "HP=%.0f STA=%.0f HNG=%.0f THR=%.0f | Speed=%.2fx | t=%.1fs\n" ..
    "Slots=%d/%d Spawns=%d Crafts=%d TxOK=%d Rollback=%d | LuaHooks=%d\n" ..
    "Bag: %s\nLast: %s",
    SIM.stats.health, SIM.stats.stamina, SIM.stats.hunger, SIM.stats.thirst,
    SIM.sim_speed, SIM.sim_time,
    #SIM.slots, SIM.max_slots, SIM.spawn_count, SIM.craft_count,
    SIM.tx_commits, SIM.tx_rollbacks, lua_hooks,
    (#inv_parts > 0) and table.concat(inv_parts, ", ") or "(empty)",
    SIM.last_event
  )
end
