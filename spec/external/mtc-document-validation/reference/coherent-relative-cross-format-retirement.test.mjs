import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {node as derNode} from './der.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawAuthorityHistory} from './raw-authority-history.mjs';
import {assessRawPublicationWitness} from './raw-publication-witness.mjs';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';

const load=name=>JSON.parse(readFileSync(new URL(`../vectors/${name}`,import.meta.url)));
const vector=load('coherent-relative-cross-format-retirement.json');
const casesVector=load('coherent-relative-cross-format-retirement-cases.json');
const expected=new Map(casesVector.cases.map(row=>[row.id,row.expected]));
const seen=new Set();
const check=(id,actual)=>{assert(expected.has(id),id);seen.add(id);
  assert.equal(actual,expected.get(id),id);};
const errorCode=run=>{try{run();return null;}catch(error){return error.code;}};
after(()=>assert.deepEqual([...seen].sort(),[...expected.keys()].sort()));
const base=load(vector.baseCorpus);
const archived=load(vector.archiveCorpus);
const prior=load(vector.priorCorpus);
const tsa=load(base.timestampCorpus);
const b64=value=>Buffer.from(value,'base64');
const bytes=item=>b64(item.base64);
const sha=value=>createHash('sha256').update(value).digest('hex');
const envelope=item=>({raw:b64(item.rawBase64),signature:b64(item.signatureBase64)});
const joined=item=>Buffer.concat([b64(item.rawBase64),b64(item.signatureBase64)]);
const authorityDomain=Buffer.from('MTC-DV-AUTHORITY-HISTORY-v1\0','ascii');
const retained=Object.fromEntries(Object.entries(vector.sharedOriginals)
  .map(([id,item])=>[id,bytes(item)]));
const expectedRetained={
  'mtc-certificate':bytes(base.certificates.target),
  'mtc-ca-representation':bytes(base.certificates.caSigning),
  'mtc-superior':bytes(base.certificates.issuer),
  'ocsp-responder-certificate':bytes(base.certificates.responder),
  'historical-status':bytes(base.records.good),
  'historical-status-direct':bytes(base.records.direct),
  'status-publication-head':joined(prior.statusHistory.resolutionHead.head),
  'status-monitor-observation':joined(prior.statusHistory.resolutionHead.monitor),
  'ldp-response':bytes(base.responses.valid),
  'landmark-publication':bytes(base.source.landmarkPublication),
  'subtree-consistency-proof':bytes(prior.targetProof.rawProofChain),
  'responder-subtree-consistency-proof':Buffer.from(base.source.responderConsistencyHex,'hex'),
  ...Object.fromEntries(prior.targetProof.checkpointSignatures.map(row=>
    [`checkpoint-signature:${row.idHex}`,
      Buffer.concat([bytes(row.message),bytes(row.signature)])])),
  ...Object.fromEntries(base.source.responderSignatures.map(row=>
    [`responder-checkpoint-signature:${row.idHex}`,
      Buffer.concat([b64(row.message),b64(row.signature)])])),
  'timestamp-tsa':bytes(tsa.objects.tsa),
  'timestamp-issuer':bytes(tsa.objects['tsa-ca'])};
const certificateDer=retained['mtc-certificate'];
const signerSpkiSha256=sha(new X509Certificate(certificateDer)
  .publicKey.export({format:'der',type:'spki'}));
const pdf=bytes(vector.formats.pades.originals.document);
const jws=bytes(vector.formats.jades.originals.document);
const publication={entries:vector.publication.entries.map(bytes),
  head:envelope(vector.publication.head),monitor:envelope(vector.publication.monitor),
  proof:bytes(vector.publication.proof),anchor:vector.publication.anchor};
const cases={pades:pdf,jades:jws};

function documentInput(){
  const issuerDer=retained['mtc-superior'];
  const responderDer=retained['ocsp-responder-certificate'];
  const relative={policy:structuredClone(base.ldpPolicy),
    ldpResponseBytes:retained['ldp-response']};
  const responderRelative={policy:structuredClone(base.source.responderPolicy),
    landmarkPublication:retained['landmark-publication'],
    referenceCheckpoint:{treeSize:base.source.reference.treeSize,
      rootHash:Buffer.from(base.source.reference.rootHashHex,'hex')},
    checkpointSignatures:base.source.responderSignatures.map(row=>({idHex:row.idHex,
      message:b64(row.message),signature:b64(row.signature)})),
    subtreeConsistencyProof:retained['responder-subtree-consistency-proof']};
  const statusReceipts=Object.fromEntries(['good','direct','directRevoked'].map(name=>{
    const recordSha256=base.records[name].sha256;
    return [recordSha256,{recordSha256,observedAt:base.status.observedAt,
      sourceId:base.status.sourceId}];
  }));
  const timestamp={tsaDer:retained['timestamp-tsa'],
    issuerDer:retained['timestamp-issuer'],
    policy:{tsaSha256:tsa.objects.tsa.sha256,
      issuerSha256:tsa.objects['tsa-ca'].sha256,...base.timestampPolicy}};
  return {certificateDer,relative,timestamp,archive:timestamp,
    lt:{issuerDer,evaluatedAt:base.status.evaluatedAt,
      statusPolicy:{issuerSha256:sha(issuerDer),sourceId:base.status.sourceId,
        compromiseMode:'use-invalidity-date'},statusReceipts,
      responderDer,responderRelative}};
}

function archiveToken(format){
  if(format==='pades'){
    const contents=[...pdf.toString('latin1').matchAll(/\/Contents\s*<([A-Fa-f0-9]+)>/g)]
      .map(match=>Buffer.from(match[1],'hex'));
    assert.equal(contents.length,2);
    return Buffer.from(contents[1].subarray(0,derNode(contents[1]).end));
  }
  const entries=JSON.parse(jws.toString('utf8')).header.etsiU.map(item=>
    JSON.parse(Buffer.from(item,'base64url').toString('utf8')));
  const arc=entries.find(item=>item.arcTst)?.arcTst;
  assert.equal(arc?.tstTokens.length,1);
  return b64(arc.tstTokens[0].val);
}

function retrieval(format){
  const selected=vector.formats[format];
  const rows=JSON.parse(b64(selected.manifest.rawBase64).toString('utf8')).items;
  const evidence={...vector.sharedOriginals,...selected.originals,
    'publication-head':{base64:joined(vector.publication.head).toString('base64')},
    'monitor-observation':{base64:joined(vector.publication.monitor).toString('base64')},
    'consistency-proof':vector.publication.proof};
  vector.publication.entries.forEach((row,index)=>evidence[`log-entry:${index}`]=row);
  assert.equal(rows.length,Object.keys(evidence).length);
  for(const row of rows)assert.equal(sha(bytes(evidence[row.id])),row.sha256,row.id);
  const supplied=rows.map(row=>({id:row.id,bytes:bytes(evidence[row.id]),
    receipt:envelope(selected.receipts[row.id])}));
  const assess=items=>assessRawRetirementClosure({policy:selected.policy,
    publication,manifest:envelope(selected.manifest),retrieved:items,
    checkAt:vector.checkAt});
  return {selected,supplied,assess};
}

test('cross-format source head has the exact six original signed entries',()=>{
  assert.equal(vector.format,'original-cross-format-relative-retirement-v1');
  assert.deepEqual(Object.keys(retained).sort(),Object.keys(expectedRetained).sort());
  for(const [id,original] of Object.entries(expectedRetained))
    assert(retained[id].equals(original),id);
  assert(pdf.equals(bytes(archived.pdfs.good)));
  assert(jws.equals(Buffer.from(archived.jws.good.json,'utf8')));
  assert(pdf.includes(retained['historical-status']));
  assert(!pdf.includes(retained['historical-status-direct']));
  const jwsStatus=JSON.parse(jws.toString('utf8')).header.etsiU.map(item=>
    JSON.parse(Buffer.from(item,'base64url').toString('utf8')))
    .find(item=>item.rVals).rVals.ocspVals;
  assert.equal(jwsStatus.length,1);
  assert(b64(jwsStatus[0]).equals(retained['historical-status']));
  assert(!b64(jwsStatus[0]).equals(retained['historical-status-direct']));
  assert.equal(sha(certificateDer),vector.targetSha256);
  assert.equal(signerSpkiSha256,vector.signerSpkiSha256);
  assert.equal(vector.publication.entries.length,6);
  for(const item of vector.publication.entries){
    assert.equal(bytes(item).length,item.bytes);
    assert.equal(sha(bytes(item)),item.sha256);
  }
  check('cross-format-source-head',assessRawPublicationWitness({policy:vector.publication.policy,
    ...publication,knownAt:vector.checkAt}).decision);
});

test('the retained direct status head answers only its selected issuer scope',()=>{
  const historical=prior.statusHistory;
  const directDer=retained['historical-status-direct'];
  const result=resolveStatusHistory({targetDer:certificateDer,
    issuerDer:retained['mtc-ca-representation'],
    relative:{policy:base.ldpPolicy,ldpResponseBytes:retained['ldp-response']},
    evaluatedAt:historical.evaluatedAt,statusPolicy:historical.statusPolicy,
    publicationPolicy:historical.publicationPolicy,premises:historical.premises,
    resolutionHead:{entries:[directDer],anchor:historical.resolutionHead.anchor,
      proof:Buffer.alloc(0),head:envelope(historical.resolutionHead.head),
      monitor:envelope(historical.resolutionHead.monitor)},laterHeads:[]});
  assert.equal(result.decision,'HISTORY_FACTS_RESOLVED');
  const external=load('raw-external-responder-history.json').mtc.statusPolicy;
  assert.notEqual(result.stream.scope,external.scope);
  const wrong=assessHistory({stateAt:vector.stateAt,
    knownAt:historical.issuedAt,
    policy:{profileId:external.profileId,
      requirements:[{role:external.role,subjectId:external.subjectId,
        scope:external.scope,sourceId:external.sourceId}]},facts:result.facts});
  check('cross-format-wrong-status-scope',wrong.decision);
  assert.equal(wrong.reasons[0].scope,external.scope);
});

for(const [format,document] of Object.entries(cases))test(
  `cross-format ${format} original authorization, document timestamp and retirement retrieval`,()=>{
    const selected=vector.formats[format];
    assert.equal(sha(document),selected.documentSha256);
    assert.equal(sha(archiveToken(format)),selected.archiveTokenSha256);
    assert.equal(sha(bytes(selected.originals['preservation-evidence'])),
      selected.archiveTokenSha256);
    assert.equal(sha(bytes(selected.originals.document)),sha(document));
    assert(bytes(selected.originals['authority-history'])
      .equals(Buffer.concat(vector.publication.entries.map(bytes))));
    const input=documentInput();
    const result=format==='pades'?assessPadesMtcSignature({...input,pdfBytes:document}):
      assessJadesMtcSignature({...input,jwsJson:document.toString('utf8')});
    check(`cross-format-${format}-document`,result.decision);
    assert.equal(result.certificateSha256,sha(certificateDer));
    assert.equal(result.relativeIssuance.responseSha256,base.responses.valid.sha256);
    assert.equal((result.documentTimestamps??result.archiveTimestamps).length,1);
    const policy={profileId:prior.authority.policy.profileId,
      requirements:[prior.authority.policy.requirements[0],
        vector.actions[`${format}-requirement`]]};
    assert.equal(policy.requirements[1].subjectId,`signer-spki:${signerSpkiSha256}`);
    assert.equal(policy.requirements[1].scope,`sha256:${sha(document)}`);
    const records=[prior.authority.objects['issuer-allow'],
      prior.authority.objects['issuer-seal'],
      vector.actions[`${format}-allow`],vector.actions[`${format}-seal`]];
    const source=assessRawAuthorityHistory({document,stateAt:vector.stateAt,
      knownAt:vector.knownAt,policy,records});
    check(`cross-format-${format}-authority`,source.decision);
    const action=source.claims.find(row=>row.role==='document-action');
    assert.equal(action.subjectId,`signer-spki:${signerSpkiSha256}`);
    assert.equal(action.scope,`sha256:${sha(document)}`);
    const resolved=resolveAuthorityHistory({document,stateAt:vector.stateAt,
      knownAt:vector.knownAt,evaluatedAt:vector.checkAt,
      authorityPolicy:policy,publicationPolicy:vector.publication.policy,
      premises:{sourceRoster:policy.requirements.map(row=>row.sourceId),
        rosterComplete:true,noBypass:true,publicationDeadlineSeconds:0,logClock:true},
      resolutionHead:publication,laterHeads:[]});
    assert.equal(resolved.decision,'HISTORY_FACTS_RESOLVED');
    const selectedQuestions=policy.requirements.map(
      ({role,subjectId,scope,sourceId})=>({role,subjectId,scope,sourceId}));
    assert.equal(selectedQuestions.length,2);
    assert.equal(resolved.streams.length,selectedQuestions.length);
    for(const selectedQuestion of selectedQuestions)
      assert(resolved.streams.some(stream=>['role','subjectId','scope','sourceId']
        .every(field=>stream[field]===selectedQuestion[field])));
    const history=assessHistory({stateAt:vector.stateAt,knownAt:vector.knownAt,
      policy:{profileId:policy.profileId,requirements:selectedQuestions},facts:resolved.facts});
    check(`cross-format-${format}-history`,history.decision);
    assert.deepEqual(history.reasons,[]);
    const {supplied,assess}=retrieval(format);
    check(`cross-format-${format}-retrieval`,assess(supplied).decision);
    const other=format==='pades'?'jades':'pades';
    check(`cross-format-${format}-old-policy`,errorCode(()=>assessRawAuthorityHistory({document,stateAt:vector.stateAt,
      knownAt:vector.knownAt,policy:prior.authority.policy,records})));
    check(`cross-format-${format}-cross-policy`,errorCode(()=>assessRawAuthorityHistory({document,stateAt:vector.stateAt,
      knownAt:vector.knownAt,policy:{...policy,requirements:[policy.requirements[0],
        vector.actions[`${other}-requirement`]]},records})));
    for(const [name,actionRecords,actionRequirement] of [
      ['old',[prior.authority.objects['action-allow'],prior.authority.objects['action-seal']],
        prior.authority.policy.requirements[1]],
      ['cross',[vector.actions[`${other}-allow`],vector.actions[`${other}-seal`]],
        vector.actions[`${other}-requirement`]]]){
      const signer=createPublicKey({key:b64(actionRequirement.publicKeySpkiBase64),
        format:'der',type:'spki'});
      for(const item of actionRecords){
        const raw=b64(item.rawBase64);
        assert(verify(null,Buffer.concat([authorityDomain,raw]),signer,
          b64(item.signatureBase64)));
        assert.equal(JSON.parse(raw.toString('utf8')).role,'document-action');
      }
      const alternate=assessRawAuthorityHistory({document,stateAt:vector.stateAt,
        knownAt:vector.knownAt,policy,records:[...records.slice(0,2),...actionRecords]});
      check(`cross-format-${format}-${name}-action`,alternate.decision);
      assert(alternate.reasons.some(row=>row.code==='AUTHORITY_SOURCE_MISSING'&&
        row.role==='document-action'&&row.subjectId===policy.requirements[1].subjectId&&
        row.scope===policy.requirements[1].scope&&
        row.sourceId===policy.requirements[1].sourceId));
    }
    const wrong=supplied.map(row=>row.id==='document'?{...row,bytes:cases[other]}:row);
    const rejected=assess(wrong);
    check(`cross-format-${format}-wrong-document`,rejected.decision);
    assert(rejected.reasons.some(row=>row.id==='document'&&
      row.code==='RETIREMENT_BYTES_MISMATCH'));
    check(`cross-format-${format}-missing-document`,assess(supplied.map(row=>
      row.id==='document'?{...row,bytes:null}:row)).decision);
    check(`cross-format-${format}-missing-receipt`,assess(supplied.map(row=>
      row.id==='document'?{...row,receipt:null}:row)).decision);
    check(`cross-format-${format}-detached-required`,errorCode(()=>assessRawRetirementClosure({policy:{...selected.policy,
      signatureForm:'detached'},publication,manifest:envelope(selected.manifest),
      retrieved:supplied,checkAt:vector.checkAt})));
    if(format==='pades')check('cross-format-pades-mixed-signature-form',errorCode(()=>
      assessRawRetirementClosure({policy:{...selected.policy,required:[
        ...selected.policy.required,{id:'extra-detached-signature',role:'detached-signature'}]},
      publication,manifest:envelope(selected.manifest),retrieved:supplied,
      checkAt:vector.checkAt})));
    if(format==='pades'){
      let reads=0;
      const oneRead={...selected.policy};
      Object.defineProperty(oneRead,'signatureForm',{get(){
        reads++;
        if(reads>1)throw Error('signatureForm read twice');
        return 'embedded';
      }});
      check('cross-format-pades-signature-form-single-read',
        assessRawRetirementClosure({policy:oneRead,publication,
          manifest:envelope(selected.manifest),retrieved:supplied,
          checkAt:vector.checkAt}).decision);
      assert.equal(reads,1);
      for(const [name,value] of [['null',null],['unsupported','hybrid']])
        check(`cross-format-pades-signature-form-${name}`,
          errorCode(()=>assessRawRetirementClosure({policy:{...selected.policy,
            signatureForm:value},publication,manifest:envelope(selected.manifest),
          retrieved:supplied,checkAt:vector.checkAt})));
    }
  });
