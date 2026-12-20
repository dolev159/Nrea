extends Node

func _ready() -> void:
	var InventoryScript = load("res://inventory.gd")
	var bag = InventoryScript.new()
	var overflow = bag.add_item("reed", 12)
	if overflow != 0 or bag.count_item("reed") != 12 or bag.used_slots() != 2:
		push_error("stacking failed")
		get_tree().quit(1)
		return
	if not bag.remove_item("reed", 5) or bag.count_item("reed") != 7:
		push_error("remove failed")
		get_tree().quit(1)
		return
	overflow = bag.add_item("ore", 80)
	if overflow <= 0:
		push_error("expected capacity overflow")
		get_tree().quit(1)
		return
	print("PACKWRIGHT_PASS reed=%s used=%s overflow=%s" % [bag.count_item("reed"), bag.used_slots(), overflow])
	get_tree().quit()
