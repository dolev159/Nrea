(module
  (type (;0;) (func (result i32)))
  (type (;1;) (func (param i32 i32) (result i32)))
  (type (;2;) (func (param i32 i32 i32 i32) (result i32)))
  (func (;0;) (type 0) (result i32)
    i32.const 1024)
  (func (;1;) (type 1) (param i32 i32) (result i32)
    local.get 0
    i32.const -1
    local.get 0
    i32.const 2
    i32.le_s
    local.get 0
    i32.const 0
    i32.ge_s
    i32.and
    select
    local.tee 0
    block (result i32)  ;; label = @1
      i32.const 0
      local.get 1
      i32.eqz
      br_if 0 (;@1;)
      drop
      i32.const 1
      local.get 1
      i32.const 1
      i32.eq
      br_if 0 (;@1;)
      drop
      i32.const 2
      local.get 1
      i32.const 2
      i32.eq
      br_if 0 (;@1;)
      drop
      i32.const 2
      local.get 1
      i32.const 3
      i32.eq
      br_if 0 (;@1;)
      drop
      i32.const -1
    end
    local.tee 1
    i32.or
    i32.const 0
    i32.lt_s
    if  ;; label = @1
      i32.const 0
      return
    end
    local.get 0
    local.get 1
    i32.ge_s)
  (func (;2;) (type 2) (param i32 i32 i32 i32) (result i32)
    (local i32)
    block (result i32)  ;; label = @1
      i32.const 1
      local.get 0
      i32.const 0
      i32.le_s
      br_if 0 (;@1;)
      drop
      i32.const 500
      local.get 0
      i32.const 500
      i32.gt_s
      br_if 0 (;@1;)
      drop
      local.get 0
    end
    local.set 4
    block (result i32)  ;; label = @1
      i32.const 800
      local.get 1
      i32.const 1
      i32.eq
      br_if 0 (;@1;)
      drop
      i32.const 1500
      local.get 1
      i32.const 2
      i32.eq
      br_if 0 (;@1;)
      drop
      i32.const 0
    end
    local.set 0
    local.get 4
    i32.const 25
    i32.ge_s
    if (result i32)  ;; label = @1
      local.get 0
      i32.const 1500
      i32.add
    else
      local.get 0
      i32.const 800
      i32.add
      local.get 0
      local.get 4
      i32.const 10
      i32.ge_s
      select
    end
    local.tee 0
    i32.const 500
    i32.add
    local.get 0
    local.get 2
    select
    local.tee 0
    i32.const 400
    i32.add
    local.get 0
    local.get 3
    i32.const 24
    i32.ge_s
    select
    local.tee 0
    i32.const 2200
    i32.gt_s
    if  ;; label = @1
      i32.const 2200
      local.set 0
    end
    local.get 4
    i32.const 4900
    i32.mul
    i32.const 12
    i32.const 1
    local.get 2
    select
    i32.mul
    local.tee 1
    i64.extend_i32_s
    local.get 0
    i64.extend_i32_s
    i64.mul
    i64.const 5000
    i64.add
    i64.const 10000
    i64.div_s
    i32.wrap_i64
    local.set 2
    i32.const 1024
    local.get 4
    i32.store
    i32.const 1028
    local.get 1
    i32.store
    i32.const 1032
    local.get 2
    i32.store
    i32.const 1036
    local.get 1
    local.get 2
    i32.sub
    i32.store
    i32.const 1040
    local.get 0
    i32.store
    local.get 0)
  (memory (;0;) 1)
  (export "resultPtr" (func 0))
  (export "computeQuote" (func 2))
  (export "isEntitled" (func 1))
  (export "memory" (memory 0)))
