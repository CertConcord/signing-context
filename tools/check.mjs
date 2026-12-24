import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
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
import {replayCredentialInfoCases} from './credinfo.mjs';
import {replayPrivateKeyCases} from './privkey.mjs';
import {replayChainCases} from './chain.mjs';
import {replayCriticalExtensionCases, replayDerWalkCases, replayEkuCases, replayGeneralNamesCases, replayNameFormCases, replayPrimitiveDerCases, replayTbsStructureCases,
  replayIssuerConstraintCases} from './eku.mjs';
import {replaySignResultCases} from './signresult.mjs';
import {replayValidityCases} from './validity.mjs';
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
const credentialInfoCount=replayCredentialInfoCases(json('credential-info-cases.json'), json('cert-key-cases.json'));
const privateKeyCount=replayPrivateKeyCases(json('private-key-cases.json'), json('cert-key-cases.json'));
const validityCount=replayValidityCases(json('validity-cases.json'), json('cert-key-cases.json'));
const signResultCount=replaySignResultCases(json('signhash-result-cases.json'), json('cert-key-cases.json'), json('mu-cases.json'));
const chainCount=replayChainCases(json('chain-cases.json'), json('cert-key-cases.json'));
const keyIdentifierCount=replayChainCases(json('key-identifier-cases.json'), json('cert-key-cases.json'), 'key-identifier');
const chainValidityCount=replayChainCases(json('chain-validity-cases.json'), json('cert-key-cases.json'), 'validity');
const ekuCount=replayEkuCases(json('eku-cases.json'), json('private-key-cases.json'));
const criticalCount=replayCriticalExtensionCases(json('critical-extension-cases.json'), json('private-key-cases.json'));
const derCount=replayDerWalkCases(json('certificate-der-cases.json'), json('private-key-cases.json'));
const namesCount=replayGeneralNamesCases(json('general-names-cases.json'), json('private-key-cases.json'));
const nameFormCount=replayNameFormCases(json('name-form-cases.json'), json('private-key-cases.json'));
const tbsCount=replayTbsStructureCases(json('tbs-structure-cases.json'), json('private-key-cases.json'));
const primitiveCount=replayPrimitiveDerCases(json('primitive-der-cases.json'), json('private-key-cases.json'));
const issuerConstraintCount=replayIssuerConstraintCases(json('issuer-constraint-cases.json'), json('private-key-cases.json'));
for(const s of json('sources.json').sources){assert(s.url.startsWith('https://'));assert(/^[a-f0-9]{64}$/.test(s.sha256));}
function walk(dir=''){for(const e of readdirSync(join(root,dir),{withFileTypes:true})){if(['.git','.runtime','node_modules'].includes(e.name))continue;const p=join(dir,e.name);if(e.isDirectory())walk(p);else{const t=readFileSync(join(root,p),'utf8');assert(!/\p{Script=Han}/u.test(t),p);assert(!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(t),p);assert(!/github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,}/.test(t),p);}}}
// Every module of tools except this one has no side effects and can be imported first, alone.
for(const m of readdirSync(new URL('.', import.meta.url)).filter(f=>f.endsWith('.mjs')&&f!=='check.mjs').sort()){
  const r=spawnSync(process.execPath,['--input-type=module','-e',`await import(${JSON.stringify(new URL(m, import.meta.url).href)})`],{encoding:'utf8'});
  assert.equal(r.status,0,m+' imported alone: '+r.stderr);
}
walk();console.log(`Draft sources, publication content, ${caseCount} synthetic vectors, ${hostCount} host-mapping vectors, ${originCount} origin-boundary vectors, ${remoteCount} remote-key vectors, ${muCount} external mu vectors, ${pqClaimCount} post-quantum claim vectors, ${certKeyCount} certified-key vectors, ${credentialInfoCount} credential-info vectors, ${privateKeyCount} private-key vectors, ${validityCount} validity vectors, ${signResultCount} signHash result vectors, ${chainCount} chain vectors, ${keyIdentifierCount} key-identifier vectors, ${chainValidityCount} chain validity vectors, ${ekuCount} extended key usage vectors, ${criticalCount} critical extension vectors, ${derCount} certificate DER vectors, ${namesCount} GeneralNames vectors, ${nameFormCount} Name form vectors, ${tbsCount} TBSCertificate structure vectors, ${primitiveCount} primitive content vectors and ${issuerConstraintCount} issuer constraint vectors verified`);
