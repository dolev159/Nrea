extends RefCounted

const SLOT_COUNT := 8
const STACK_MAX := 9

var slots: Array = []

func _init() -> void:
	slots.resize(SLOT_COUNT)
	for i in SLOT_COUNT:
		slots[i] = {"id": "", "count": 0}

func add_item(item_id: String, amount: int) -> int:
	var remaining := amount
	for i in SLOT_COUNT:
		if remaining <= 0:
			break
		if slots[i].id == item_id and slots[i].count < STACK_MAX:
			var space = STACK_MAX - slots[i].count
			var moved = remaining if remaining < space else space
			slots[i].count += moved
			remaining -= moved
	for i in SLOT_COUNT:
		if remaining <= 0:
			break
		if slots[i].id == "":
			var moved = remaining if remaining < STACK_MAX else STACK_MAX
			slots[i] = {"id": item_id, "count": moved}
			remaining -= moved
	return remaining

func remove_item(item_id: String, amount: int) -> bool:
	if count_item(item_id) < amount:
		return false
	var remaining := amount
	for i in SLOT_COUNT:
		if remaining <= 0:
			break
		if slots[i].id == item_id:
			var moved = remaining if remaining < slots[i].count else slots[i].count
			slots[i].count -= moved
			remaining -= moved
			if slots[i].count == 0:
				slots[i] = {"id": "", "count": 0}
	return true

func count_item(item_id: String) -> int:
	var total := 0
	for slot in slots:
		if slot.id == item_id:
			total += slot.count
	return total

func used_slots() -> int:
	var used := 0
	for slot in slots:
		if slot.id != "":
			used += 1
	return used
