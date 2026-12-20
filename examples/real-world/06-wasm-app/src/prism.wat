(module
  (func $mix (export "mix") (param $a i32) (param $b i32) (result i32)
    (i32.add
      (i32.mul (local.get $a) (local.get $b))
      (i32.const 3)))
  (func $gate (export "gate") (param $code i32) (result i32)
    (i32.eq (local.get $code) (i32.const 7)))
)
