extends Node2D

func _ready() -> void:
	var CourierScript = load("res://courier.gd")
	var sim = CourierScript.new()
	for _i in 5:
		sim.step(1, false)
	sim.step(1, true)
	for _i in 3:
		sim.step(1, false)
	sim.step(1, true)
	for _i in 6:
		sim.step(1, false)
	if sim.seeds < 3 or not sim.finished:
		push_error("Ridge Courier self-test failed seeds=%s finished=%s tile=%s" % [sim.seeds, sim.finished, sim.tile])
		get_tree().quit(1)
		return
	print("RIDGE_COURIER_PASS checksum=%s" % sim.checksum())
	get_tree().quit()
