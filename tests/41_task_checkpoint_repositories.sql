-- RUST-094: Task parentage, Task CAS cursor and immutable checkpoint history.
\set ON_ERROR_STOP on
SET client_min_messages=warning;

-- The Invocation fixture is created by tests/21_invocation_lifecycle.sql.
SET ROLE qembed_runtime;
SELECT set_config('app.tenant_id','aaaaaaaa-0000-0000-0000-000000000001',false);

SELECT tt.try('RUST-094 create Pending Task with zero cursor','ok',$q$
  INSERT INTO object_tasks(id,tenant_id,object_id,status)
  VALUES ('94000000-0000-0000-0000-000000000001',
          'aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001','Pending')
$q$);

SELECT tt.try('RUST-094 attach first Invocation child','ok',$q$
  INSERT INTO task_invocations(tenant_id,object_id,task_id,invocation_id)
  VALUES ('aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001',
          '94000000-0000-0000-0000-000000000001',
          '1a000000-0000-0000-0000-000000000001')
$q$);
SELECT tt.try('RUST-094 Task child attachment advances version','ok',$q$
  UPDATE object_tasks SET version=version+1
   WHERE id='94000000-0000-0000-0000-000000000001' AND version=0
$q$);
SELECT tt.try('RUST-094 Pending -> Running advances version','ok',$q$
  UPDATE object_tasks SET status='Running',version=version+1
   WHERE id='94000000-0000-0000-0000-000000000001' AND version=1
$q$);
SELECT tt.try('RUST-094 first checkpoint advances Task cursor and version','ok',$q$
  UPDATE object_tasks SET checkpoint='{"cursor":0}'::jsonb,
      last_checkpoint_sequence=1,last_step_index=0,version=version+1
   WHERE id='94000000-0000-0000-0000-000000000001' AND version=2
$q$);
SELECT tt.try('RUST-094 persist checkpoint history row','ok',$q$
  INSERT INTO task_checkpoints(tenant_id,object_id,task_id,invocation_id,sequence,step_index,state)
  VALUES ('aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001',
          '94000000-0000-0000-0000-000000000001',
          '1a000000-0000-0000-0000-000000000001',1,0,'{"cursor":0}'::jsonb)
$q$);

SELECT tt.chk('RUST-094 Task has one Invocation and one durable checkpoint',
  $q$SELECT (SELECT count(*)=1 FROM task_invocations WHERE task_id='94000000-0000-0000-0000-000000000001')
      AND (SELECT count(*)=1 FROM task_checkpoints WHERE task_id='94000000-0000-0000-0000-000000000001')
      AND (SELECT version=3 AND last_checkpoint_sequence=1 AND last_step_index=0
             FROM object_tasks WHERE id='94000000-0000-0000-0000-000000000001')$q$);

SELECT tt.try('RUST-094 reject repeated checkpoint step','err',$q$
  UPDATE object_tasks SET checkpoint='{"cursor":0}'::jsonb,
      last_checkpoint_sequence=2,last_step_index=0,version=version+1
   WHERE id='94000000-0000-0000-0000-000000000001' AND version=3
$q$);
SELECT tt.try('RUST-094 reject skipped checkpoint sequence','err',$q$
  UPDATE object_tasks SET checkpoint='{"cursor":1}'::jsonb,
      last_checkpoint_sequence=3,last_step_index=2,version=version+1
   WHERE id='94000000-0000-0000-0000-000000000001' AND version=3
$q$);
SELECT tt.try('RUST-094 reject invalid Task transition Running -> Pending','err',$q$
  UPDATE object_tasks SET status='Pending',version=version+1
   WHERE id='94000000-0000-0000-0000-000000000001' AND version=3
$q$);
SELECT tt.try('RUST-094 checkpoint history is immutable','err',$q$
  UPDATE task_checkpoints SET state='{"tampered":true}'::jsonb
   WHERE task_id='94000000-0000-0000-0000-000000000001' AND sequence=1
$q$);
SELECT tt.try('RUST-094 Task attachment history is immutable','err',$q$
  DELETE FROM task_invocations
   WHERE task_id='94000000-0000-0000-0000-000000000001'
$q$);

-- RLS is checked on the new child tables, not just on object_tasks.
RESET ROLE;
SET ROLE qembed_runtime;
SELECT set_config('app.tenant_id','bbbbbbbb-0000-0000-0000-000000000002',false);
SELECT tt.chk('RUST-094 Task child rows are hidden from another tenant',
  $q$SELECT count(*)=0 FROM task_invocations WHERE task_id='94000000-0000-0000-0000-000000000001'
       AND tenant_id='aaaaaaaa-0000-0000-0000-000000000001'$q$);
SELECT tt.try('RUST-094 cross-tenant checkpoint insert is rejected','err',$q$
  INSERT INTO task_checkpoints(tenant_id,object_id,task_id,invocation_id,sequence,step_index,state)
  VALUES ('aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001',
          '94000000-0000-0000-0000-000000000001',
          '1a000000-0000-0000-0000-000000000001',2,1,'{"cursor":1}'::jsonb)
$q$);
RESET ROLE;
