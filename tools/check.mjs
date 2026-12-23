import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {resolve,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {replayCases} from './replay.mjs';
import {replayHostCases} from './hosts.mjs';
import {replayOriginCases} from './origin.mjs';
import {replayRemoteCases} from './remote.mjs';
import {replayMuCases} from './mu.mjs';
import {replayPqClaimCases} from './pqclaim.mjs';
import {replayCertKeyCases} from './certkey.mjs';
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const json=p=>JSON.parse(readFileSync(join(root,p),'utf8'));
assert.equal(json('draft.json').stable,false);
const edition=json('draft.json').edition;assert.equal(edition,'draft-01');const editionNumber=edition.slice(6);
assert.equal(readFileSync(join(root,'draft.md'),'utf8').split('\n')[0],'# Protected Signing Operation Context — draft '+editionNumber);
assert(readFileSync(join(root,'README.md'),'utf8').includes('**Draft '+editionNumber+', a working proposal.**'));
assert.equal(json('package.json').version,'0.1.0-draft.'+Number(editionNumber));
assert.equal(json('package.json').private,true);
const caseCount=replayCases(json('cases.json'));
const hostCount=replayHostCases(json('host-cases.json'));
const originCount=replayOriginCases(json('origin-cases.json'));
const remoteCount=replayRemoteCases(json('remote-cases.json'));
const muCount=replayMuCases(json('mu-cases.json'));
const pqClaimCount=replayPqClaimCases(json('pq-claim-cases.json'));
const certKeyCount=replayCertKeyCases(json('cert-key-cases.json'));
for(const s of json('sources.json').sources){assert(s.url.startsWith('https://'));assert(/^[a-f0-9]{64}$/.test(s.sha256));}
function walk(dir=''){for(const e of readdirSync(join(root,dir),{withFileTypes:true})){if(['.git','.runtime','node_modules'].includes(e.name))continue;const p=join(dir,e.name);if(e.isDirectory())walk(p);else{const t=readFileSync(join(root,p),'utf8');assert(!/\p{Script=Han}/u.test(t),p);assert(!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(t),p);assert(!/github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,}/.test(t),p);}}}
walk();console.log(`Draft sources, publication content, ${caseCount} synthetic vectors, ${hostCount} host-mapping vectors, ${originCount} origin-boundary vectors, ${remoteCount} remote-key vectors, ${muCount} external mu vectors, ${pqClaimCount} post-quantum claim vectors and ${certKeyCount} certified-key vectors verified`);
