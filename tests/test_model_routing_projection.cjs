const assert=require('node:assert/strict'),{build}=require('../agentguard/static/collaboration-model.js');
const a='Qwen/Qwen3.5-35B-A3B',b='zai-org/GLM-5.3-Flash';
const events=[
  {seq:1,kind:'plan_validated',actor:'planner',data:{source:'deterministic',tasks:[{id:'T001',role:'process',goal:'检查进程',evidence_ids:['E001']}] }},
  {seq:2,kind:'task_started',actor:'process',data:{task_id:'T001'}},
  {seq:3,kind:'model_call',actor:'process',data:{task_id:'T001',model:a,model_requested:a,model_selection:{mode:'dispatcher',source:'host_policy',reason:'按进程角色选择池内模型',role:'process',stage:'analysis',pool:[a,b]}}},
  {seq:4,kind:'model_response',actor:'process',data:{task_id:'T001',model:a,model_returned:'provider-returned-a'}},
  {seq:5,kind:'model_call',actor:'critic',data:{model:b,model_selection:{mode:'fixed',source:'role_override',reason:'使用复核角色固定模型',role:'critic',stage:'review',pool:[a,b]}}}
];
const run={id:'routing-fixture',mode:'api',status:'running',events,collaboration:{tasks:[{id:'T001',selected_model:'FUTURE-MODEL'}]}};let checks=0;const check=(label,value)=>{assert(value,label);checks++;};const at=seq=>build(run,{follow:false,selectedEvent:seq-1});
let model=at(2),node=model.nodes.find(node=>node.taskId==='T001');check('No final aggregate model leaks before a real call',node.requestedModels.length===0);
model=at(3);node=model.nodes.find(node=>node.taskId==='T001');check('Model identity and reason begin at actual HTTP attempt',node.requestedModels[0]===a&&node.modelSelections[0].reason==='按进程角色选择池内模型');check('Provider response is not inferred from request',node.returnedModels.length===0);
model=at(4);check('Provider-returned identity is preserved separately',model.nodes.find(node=>node.taskId==='T001').returnedModels[0]==='provider-returned-a');
model=at(5);check('Reviewer can show a genuinely different requested model',model.nodes.find(node=>node.id==='critic').requestedModels[0]===b);check('Local planner does not pretend to have model identity',model.nodes.find(node=>node.id==='planner').requestedModels.length===0);
const selected=build(run,{follow:false,selectedEvent:2,selection:{kind:'node',id:'task:T001'}}).selection;check('Inspectable detail carries exact requested model and decision reason',selected.text.includes(a)&&selected.text.includes('按进程角色选择池内模型')&&!selected.text.includes('provider-returned-a'));
console.log(JSON.stringify({status:'passed',checks,scope:'Event-only model routing projection; no network'}));
