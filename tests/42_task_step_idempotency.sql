-- RUST-096: durable Task step identity and completed-step replay suppression.
\set ON_ERROR_STOP on
SET client_min_messages=warning;

SET ROLE qembed_runtime;
SELECT set_config('app.tenant_id','aaaaaaaa-0000-0000-0000-000000000001',false);

SELECT tt.try('RUST-096 create Task for step execution','ok',$q$
  INSERT INTO object_tasks(id,tenant_id,object_id,status)
  VALUES ('96000000-0000-0000-0000-000000000001',
          'aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001','Pending')
$q$);
SELECT tt.try('RUST-096 attach Invocation to Task','ok',$q$
  INSERT INTO task_invocations(tenant_id,object_id,task_id,invocation_id)
  VALUES ('aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001',
          '96000000-0000-0000-0000-000000000001',
          '1a000000-0000-0000-0000-000000000001')
$q$);
UPDATE object_tasks SET version=version+1
 WHERE id='96000000-0000-0000-0000-000000000001' AND version=0;
UPDATE object_tasks SET status='Running',version=version+1
 WHERE id='96000000-0000-0000-0000-000000000001' AND version=1;

SELECT tt.try('RUST-096 persist Started marker before executing step','ok',$q$
  INSERT INTO task_step_executions(
    tenant_id,object_id,task_id,step_index,invocation_id,idempotency_key,input_hash,status)
  VALUES ('aaaaaaaa-0000-0000-0000-000000000001',
          '0b000000-0000-0000-0000-000000000001',
          '96000000-0000-0000-0000-000000000001',0,
          '1a000000-0000-0000-0000-000000000001',
          'task:96000000-0000-0000-0000-000000000001:step:0',
          decode(repeat('11',32),'hex'),'Started')
$q$);
SELECT tt.chk('RUST-096 retry observes same Started row and stable idempotency key',
  $q$SELECT count(*)=1 AND min(status)='Started'
       AND min(idempotency_key)='task:96000000-0000-0000-0000-000000000001:step:0'
      FROM task_step_executions WHERE task_id='96000000-0000-0000-0000-000000000001'$q$);

BEGIN;
WITH advanced AS (
  UPDATE object_tasks SET checkpoint='{"result":"done"}'::jsonb,
      last_checkpoint_sequence=1,last_step_index=0,version=version+1
   WHERE id='96000000-0000-0000-0000-000000000001' AND version=2
   RETURNING tenant_id,object_id,id
)
INSERT INTO task_checkpoints(tenant_id,object_id,task_id,invocation_id,sequence,step_index,state)
SELECT tenant_id,object_id,id,'1a000000-0000-0000-0000-000000000001',
       1,0,'{"result":"done"}'::jsonb FROM advanced;

SELECT tt.try('RUST-096 mark step Completed only with matching immutable checkpoint','ok',$q$
  UPDATE task_step_executions SET status='Completed',result='{"result":"done"}'::jsonb,
      completed_step_index=0,completed_at=now()
   WHERE task_id='96000000-0000-0000-0000-000000000001' AND step_index=0 AND status='Started'
$q$);
COMMIT;

SELECT tt.chk('RUST-096 completed step has exactly one checkpoint',
  $q$SELECT status='Completed' AND completed_step_index=0
       AND (SELECT count(*)=1 FROM task_checkpoints
             WHERE task_id='96000000-0000-0000-0000-000000000001' AND step_index=0)
      FROM task_step_executions
      WHERE task_id='96000000-0000-0000-0000-000000000001' AND step_index=0$q$);
SELECT tt.try('RUST-096 completed step is immutable','err',$q$
  UPDATE task_step_executions SET result='{"tampered":true}'::jsonb
   WHERE task_id='96000000-0000-0000-0000-000000000001' AND step_index=0
$q$);
SELECT tt.try('RUST-096 completed step cannot be deleted','err',$q$
  DELETE FROM task_step_executions
   WHERE task_id='96000000-0000-0000-0000-000000000001' AND step_index=0
$q$);

RESET ROLE;
SET ROLE qembed_runtime;
SELECT set_config('app.tenant_id','bbbbbbbb-0000-0000-0000-000000000002',false);
SELECT tt.chk('RUST-096 step ledger is tenant isolated',
  $q$SELECT count(*)=0 FROM task_step_executions
      WHERE task_id='96000000-0000-0000-0000-000000000001'$q$);
RESET ROLE;
