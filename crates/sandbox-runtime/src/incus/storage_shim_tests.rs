//! Executable API/CLI shims only. No test talks to an Incus daemon.
use super::shim_tests::{DnsTestClock, install_executable, log_invoked, write_shim};
use super::{IncusClient, IncusKvmRuntime};
use crate::{CreateSandboxRequest, GIB_BYTES, RootDisk, SandboxRuntime, StorageDriver};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn fixture() -> (IncusKvmRuntime, PathBuf) {
    let (binary, log) = write_shim("c37_start_gated");
    let delegate = binary.with_file_name("delegate");
    let source = fs::read_to_string(&binary)
        .unwrap()
        .replace("incus.log", "delegate.log");
    install_executable(&delegate, &source, 0o755);
    install_executable(&binary, SCRIPT, 0o755);
    let mut client = IncusClient::new(binary.to_string_lossy().into_owned(), "default");
    client.set_host_state_dir(log.parent().unwrap().join("host-state"));
    // Room for every readiness exec (create adds the root-grow helper and
    // the guest-sudo step, both bounded by this budget too) when the suite
    // runs in parallel. No test here expects the budget to run out, so it
    // is only a hang guard: 20 s ran out with the 16 storage tests sharing
    // a loaded 8-core host (each create is hundreds of python shim calls).
    client.agent_timeout = Duration::from_secs(120);
    let mut runtime = IncusKvmRuntime::from_test_client(client);
    runtime.override_network_test_state(log.parent().unwrap().join("host-state"), Vec::new());
    fs::write(log.parent().unwrap().join("allocation-list"), "").unwrap();
    let clock = DnsTestClock::install(runtime.client_mut());
    runtime.client_mut().cancelled =
        Some(std::sync::Arc::new(clock.permit(Duration::from_secs(600))));
    (runtime, log)
}
fn root(runtime: &IncusKvmRuntime, pool: &str) -> RootDisk {
    RootDisk {
        pool: runtime.initialize_storage_pool(pool, None).unwrap(),
        disk_gi_b: sandbox_protocol::vm_size_limits()
            .unwrap()
            .disk_gi_b_default,
    }
}
fn write_json(log: &Path, name: &str, value: serde_json::Value) {
    fs::write(
        log.parent().unwrap().join(name),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
}
fn reconnect(req: &CreateSandboxRequest) -> crate::ReconnectSandboxRequest {
    crate::ReconnectSandboxRequest {
        vm_size: req.vm_size,
        lease: req.lease.clone(),
        template_fingerprint: req.template_digest.clone(),
        architecture: req.architecture.clone(),
        guest: req.guest.clone(),
        sandbox_id: req.sandbox_id.clone(),
        instance_name: req.instance_name.clone(),
        operation_id: "resume".into(),
        idempotency_key: "resume".into(),
        egress_policy: req.egress_policy.clone(),
        egress_policy_hash: req.egress_policy_hash.clone(),
        egress_admission: crate::egress::EgressAdmission::PERMITTED,
        guest_sudo: false,
        nested_virt: false,
    }
}
fn no_mutation(log: &Path) {
    for line in fs::read_to_string(log).unwrap().lines() {
        assert!(
            ![
                "init ",
                "start ",
                "config ",
                "stop ",
                "delete ",
                "network create ",
                "network set ",
                "network edit ",
                "storage volume file push "
            ]
            .iter()
            .any(|s| line.starts_with(s)),
            "{line}"
        );
    }
}

#[test]
fn storage_resources_four_drivers_loop_backing_and_strict_bounds_without_writes() {
    let (runtime, log) = fixture();
    for (name, driver) in [
        ("dir", StorageDriver::Dir),
        ("lvm", StorageDriver::Lvm),
        ("zfs", StorageDriver::Zfs),
        ("btrfs", StorageDriver::Btrfs),
    ] {
        write_json(
            &log,
            "pool.json",
            json!({"driver":name,"status":"Created","config":{"source":"/operator/loop.img"}}),
        );
        let (observed, resources) = runtime.client().storage_resources("pool-a").unwrap();
        assert_eq!(observed, driver);
        assert_eq!(resources.free_bytes(), 200 * GIB_BYTES);
    }
    for value in [
        json!({}),
        json!({"space":{"total":0,"used":0}}),
        json!({"space":{"total":4,"used":5}}),
        json!({"space":{"total":4,"used":-1}}),
        json!({"space":{"total":4,"used":1.5}}),
        json!({"space":{"total":"4","used":1}}),
    ] {
        write_json(&log, "resources.json", value);
        assert!(runtime.client().storage_resources("pool-a").is_err());
    }
    fs::write(
        log.parent().unwrap().join("resources.json"),
        r#"{"space":{"total":18446744073709551616,"used":1}}"#,
    )
    .unwrap();
    assert!(runtime.client().storage_resources("pool-a").is_err());
    no_mutation(&log);
    assert!(!fs::read_to_string(log).unwrap().contains("project create"));
}

#[test]
fn storage_marker_create_once_bound_missing_never_restamps_and_inspection_never_creates() {
    let (runtime, log) = fixture();
    assert!(runtime.client().read_storage_marker("pool-a").is_err());
    assert!(!log_invoked(&log, "storage volume file push"));
    let root = root(&runtime, "pool-a");
    assert_eq!(
        runtime.initialize_storage_pool("pool-a", None).unwrap(),
        root.pool
    );
    assert_eq!(
        runtime
            .initialize_storage_pool("pool-a", Some(&root.pool))
            .unwrap(),
        root.pool
    );
    let text = fs::read_to_string(&log).unwrap();
    assert_eq!(text.matches("storage volume file push").count(), 1);
    assert_eq!(text.matches("-X POST").count(), 1);
    assert!(text.contains("\"size\":\"1GiB\""));
    assert!(!text.contains("-X PUT") && !text.contains("-X PATCH"));
    fs::remove_file(log.parent().unwrap().join("marker-pool-a.json")).unwrap();
    fs::write(&log, "").unwrap();
    assert!(
        runtime
            .initialize_storage_pool("pool-a", Some(&root.pool))
            .is_err()
    );
    assert!(!fs::read_to_string(log).unwrap().contains("POST"));
}

#[test]
fn storage_marker_conflict_waits_for_winner_never_writes_and_timeout_never_claims_creation() {
    for mode in [
        "conflict",
        "conflict-incomplete",
        "ambiguous",
        "denied",
        "push-denied",
    ] {
        let (runtime, log) = fixture();
        fs::write(log.parent().unwrap().join("create-mode"), mode).unwrap();
        let result = runtime.initialize_storage_pool("pool-a", None);
        assert_eq!(result.is_ok(), mode == "conflict", "{mode}: {result:?}");
        let text = fs::read_to_string(&log).unwrap();
        assert_eq!(
            text.matches("storage volume file push").count(),
            usize::from(mode == "push-denied"),
            "{mode}"
        );
        assert!(!text.contains("-X PUT") && !text.contains("-X PATCH"));
        if mode == "ambiguous" {
            fs::write(&log, "").unwrap();
            assert!(runtime.initialize_storage_pool("pool-a", None).is_err());
            assert!(!fs::read_to_string(&log).unwrap().contains("POST"));
        }
    }
}

#[test]
fn storage_marker_file_loss_swap_metadata_change_and_rights_are_pool_local_failures() {
    for mode in [
        "missing-file",
        "missing-file-751",
        "missing-volume",
        "malformed-file",
        "different-file",
        "metadata-swap",
        "file-denied",
        "file-flood",
        "pool-offline",
        "pool-missing",
        "volumes-denied",
    ] {
        let (runtime, log) = fixture();
        let a = root(&runtime, "pool-a");
        let b = root(&runtime, "pool-b");
        fs::write(log.parent().unwrap().join("fault-pool-a"), mode).unwrap();
        let err = runtime.observe_storage_pool(&a.pool).unwrap_err();
        assert_eq!(
            err.storage_reason(),
            ([
                "missing-file",
                "missing-file-751",
                "missing-volume",
                "pool-missing"
            ]
            .contains(&mode))
            .then_some(sandbox_protocol::capacity_v11::StorageReason::Missing),
            "{mode}"
        );
        runtime.observe_storage_pool(&b.pool).unwrap();
        fs::write(&log, "").unwrap();
        assert!(
            runtime
                .initialize_storage_pool("pool-a", Some(&a.pool))
                .is_err()
        );
        assert!(!fs::read_to_string(&log).unwrap().contains("POST"));
    }
}

#[test]
fn storage_project_owns_volumes_including_default_semantics_never_updates_sharing() {
    let (runtime, log) = fixture();
    runtime.client().ensure_project().unwrap();
    for config in [json!({"features.storage.volumes":"false"}), json!({})] {
        write_json(&log, "project.json", json!({"config": config}));
        let client = IncusClient::new(runtime.client().binary.clone(), "wssp");
        assert!(client.ensure_project().is_err());
    }
    write_json(
        &log,
        "project.json",
        json!({"config":{"features.profiles":"false","features.images":"false","features.storage.volumes":"true"}}),
    );
    let client = IncusClient::new(runtime.client().binary.clone(), "wssp");
    client.ensure_project().unwrap();
    assert!(!fs::read_to_string(log).unwrap().contains("project set"));
}

#[test]
fn storage_physical_credit_clamps_to_commitments_excludes_caches_and_falls_back_to_zero() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    for (driver, trusted) in [
        ("dir", false),
        ("lvm", true),
        ("zfs", true),
        ("btrfs", false),
    ] {
        write_json(
            &log,
            "pool.json",
            json!({"driver":driver,"status":"Created","config":{}}),
        );
        let usage = runtime
            .storage_physical_usage(
                &root.pool,
                &["wssp-sbx-a".into(), "wssp-sbx-b".into()],
                5 * GIB_BYTES,
            )
            .unwrap();
        assert_eq!(usage.trusted, trusted);
        assert_eq!(usage.charged_bytes, if trusted { 5 * GIB_BYTES } else { 0 });
    }
    write_json(
        &log,
        "pool.json",
        json!({"driver":"lvm","status":"Created","config":{"lvm.use_thinpool":"false"}}),
    );
    assert_eq!(
        runtime
            .storage_physical_usage(&root.pool, &["wssp-sbx-a".into()], u64::MAX)
            .unwrap()
            .charged_bytes,
        0
    );
    write_json(
        &log,
        "pool.json",
        json!({"driver":"zfs","status":"Created","config":{}}),
    );
    write_json(
        &log,
        "usage.json",
        json!({"usage":{"total":1000*GIB_BYTES}}),
    );
    assert_eq!(
        runtime
            .storage_physical_usage(&root.pool, &["wssp-sbx-a".into()], u64::MAX)
            .unwrap()
            .charged_bytes,
        0
    );
    let text = fs::read_to_string(log).unwrap();
    assert!(
        !text.contains("/volumes/custom/wssp-pool-marker/state")
            && !text.contains("/volumes/image/")
    );
}

#[test]
fn storage_census_ignores_marker_images_containers_snapshots_and_unrelated_volumes() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    write_json(
        &log,
        "volumes.json",
        json!([
            {"type":"custom","name":"wssp-pool-marker"},
            {"type":"custom","name":"wssp-sbx-custom"},
            {"type":"container","name":"wssp-sbx-container"},
            {"type":"image","name":"native-cache"},
            {"type":"virtual-machine","name":"unrelated"},
        {"type":"virtual-machine","name":"wssp-sbx-orphan/snapshot"},
            {"type":"virtual-machine","name":"wssp-sbx-orphan","config":{"size":"34359738368"}},
            {"type":"virtual-machine","name":"wssp-sbx-uncertain","config":{}}
        ]),
    );
    let census = runtime.storage_root_census(&root.pool).unwrap();
    assert_eq!(census.roots.len(), 2);
    assert_eq!(census.roots[0].instance_name, "wssp-sbx-orphan");
    assert_eq!(census.roots[0].size_bytes, Some(32 * GIB_BYTES));
    assert_eq!(census.roots[1].size_bytes, None);
    fs::write(log.parent().unwrap().join("lose-during-census"), "").unwrap();
    assert!(runtime.storage_root_census(&root.pool).is_err());
}

#[test]
fn storage_absence_requires_healthy_original_marker_vm_and_root_absence() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    let name = "wssp-sbx-sbx-1";
    let proof = runtime.prove_root_absent(&root, name).unwrap();
    assert_eq!(proof.pool(), &root.pool);
    assert_eq!(proof.instance_name(), name);
    write_json(
        &log,
        "volumes.json",
        json!([{"type":"virtual-machine","name":name,"config":{"size":"32GiB"}}]),
    );
    assert!(runtime.prove_root_absent(&root, name).is_err());
    write_json(&log, "volumes.json", json!([]));
    fs::write(log.parent().unwrap().join("fault-pool-a"), "pool-offline").unwrap();
    assert!(runtime.prove_root_absent(&root, name).is_err());
    fs::remove_file(log.parent().unwrap().join("fault-pool-a")).unwrap();
    fs::write(log.parent().unwrap().join("launched"), "").unwrap();
    assert!(runtime.prove_root_absent(&root, name).is_err());
}

#[test]
fn storage_final_pool_size_and_actual_root_name_are_pinned_before_native_init_and_start() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    fs::write(log.parent().unwrap().join("profile-root-name"), "rootfs").unwrap();
    // Explicit selection does not query resources/marker on the profile pool.
    fs::write(log.parent().unwrap().join("fault-default"), "pool-offline").unwrap();
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    runtime.create_sandbox_on_storage(&req, &root).unwrap();
    runtime.create_sandbox_on_storage(&req, &root).unwrap();
    runtime
        .reconnect_sandbox_on_storage(&reconnect(&req), &root)
        .unwrap();
    fs::write(log.parent().unwrap().join("stopped-instance"), "").unwrap();
    runtime
        .reconnect_sandbox_on_storage(&reconnect(&req), &root)
        .unwrap();
    let bound = runtime
        .client()
        .bind_instance(
            &req.instance_name,
            &req.sandbox_id,
            &req.template_digest,
            None,
        )
        .unwrap();
    runtime
        .client()
        .with_root_disk(&root)
        .unwrap()
        .start(&bound, req.vm_size, &root)
        .unwrap();
    let text = fs::read_to_string(&log).unwrap();
    let init = text.lines().find(|s| s.starts_with("init ")).unwrap();
    assert!(
        init.contains("--storage pool-a --device rootfs,size=32GiB -- "),
        "{init}"
    );
    assert!(!init.contains("--device eth0"));
    assert_eq!(text.lines().filter(|s| s.starts_with("init ")).count(), 1);
    assert!(!text.contains("/storage-pools/default"));
}

#[test]
fn storage_drift_refuses_create_adoption_warm_cold_and_direct_start_before_mutation() {
    for fault in [
        "effective-pool",
        "effective-size",
        "local-pool",
        "local-size",
        "local-missing",
        "volume-size",
        "state-size-missing",
        "root-source",
        "missing-file",
    ] {
        let (runtime, log) = fixture();
        let root = root(&runtime, "pool-a");
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        runtime.create_sandbox_on_storage(&req, &root).unwrap();
        for stopped in [false, true] {
            if stopped {
                fs::write(log.parent().unwrap().join("stopped-instance"), "").unwrap();
            }
            fs::write(log.parent().unwrap().join("root-fault"), fault).unwrap();
            for path in ["create", "reconnect", "direct"] {
                fs::write(&log, "").unwrap();
                let failed = match path {
                    "create" => runtime.create_sandbox_on_storage(&req, &root).map(|_| ()),
                    "reconnect" => runtime
                        .reconnect_sandbox_on_storage(&reconnect(&req), &root)
                        .map(|_| ()),
                    _ => {
                        let bound = runtime
                            .client()
                            .bind_instance(
                                &req.instance_name,
                                &req.sandbox_id,
                                &req.template_digest,
                                None,
                            )
                            .unwrap();
                        runtime
                            .client()
                            .with_root_disk(&root)
                            .unwrap()
                            .start(&bound, req.vm_size, &root)
                            .map(|_| ())
                    }
                };
                assert!(failed.is_err(), "{fault} {path} {stopped}");
                no_mutation(&log);
            }
        }
    }
}

/// Incus refuses `storage volume delete` for a `virtual-machine` volume
/// (Incus 7.7 storage API): a listed orphan root fails closed with a named
/// error and no CLI call; an absent one is nothing to do.
#[test]
fn an_orphan_vm_root_is_refused_for_the_operator_without_a_cli_delete() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    write_json(
        &log,
        "volumes.json",
        json!([
            {"type":"virtual-machine","name":"wssp-sbx-orphan","config":{"size":"34359738368"}}
        ]),
    );
    // Only the calls of the discard itself (pool setup stamps its marker).
    fs::write(&log, "").unwrap();
    let error = runtime
        .delete_orphan_root(&root, "wssp-sbx-orphan")
        .unwrap_err();
    assert_eq!(
        error.code,
        sandbox_protocol::SandboxErrorCode::UnsupportedCapability
    );
    assert!(error.message.starts_with("orphan_root_needs_operator"));
    runtime.delete_orphan_root(&root, "wssp-sbx-gone").unwrap();
    assert!(
        !fs::read_to_string(&log)
            .unwrap()
            .lines()
            .any(|line| line.contains("volume delete"))
    );
    no_mutation(&log);
}

#[test]
fn storage_native_copy_failure_retains_orphan_and_cancelled_reads_never_prove_absence() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    fs::write(log.parent().unwrap().join("native-failure"), "ENOSPC").unwrap();
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    let error = runtime.create_sandbox_on_storage(&req, &root).unwrap_err();
    assert_eq!(
        error.state(),
        sandbox_protocol::OperationState::UnknownOutcome
    );
    assert_eq!(
        runtime.storage_root_census(&root.pool).unwrap().roots.len(),
        1
    );
    assert!(
        runtime
            .prove_root_absent(&root, &req.instance_name)
            .is_err()
    );
    let permit = std::sync::Arc::new(crate::RuntimePermit::default());
    permit.revoke();
    assert!(
        runtime
            .with_cancellation(permit)
            .prove_root_absent(&root, &req.instance_name)
            .is_err()
    );
    assert!(!log_invoked(&log, "start"));
}

#[test]
fn storage_marker_reads_have_deadline_and_output_bounds() {
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    fs::write(log.parent().unwrap().join("fault-pool-a"), "file-timeout").unwrap();
    let mut client = runtime.client().clone();
    client.agent_timeout = Duration::from_millis(100);
    let started = Instant::now();
    assert!(client.observe_storage_pool(&root.pool).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

const SCRIPT: &str = r#"#!/usr/bin/python3
import sys, json, pathlib, subprocess, time, os
from urllib.parse import urlsplit, parse_qs
base = pathlib.Path(__file__).parent
args = sys.argv[1:]
project = 'default'
if args[:1] == ['--project']:
    project, args = args[1], args[2:]
with (base/'incus.log').open('a') as log:
    log.write(' '.join(args).replace('\n', r'\n')+'\n')
def text(name, default=''):
    p=base/name
    return p.read_text() if p.exists() else default
def obj(name, default):
    return json.loads(text(name, json.dumps(default)))
def emit(metadata, code=200):
    print(json.dumps({'type':'sync' if code==200 else 'error','status_code':code,'error_code':0 if code==200 else code,'metadata':metadata}))
    sys.exit(0)
def marker(pool):
    return base/('marker-'+pool+'.json')
def fault(pool):
    return text('fault-'+pool)
def delegate(argv):
    # Its log is separate, leaving one deterministic record per external call.
    out=subprocess.run([str(base/'delegate'),'--project',project,*argv],capture_output=True)
    return out
if args[:2] == ['project','list']:
    print('[{"name":"default"},{"name":"wssp"}]'); sys.exit(0)
if args[:1]==['profile'] and (base/'profile-extra.json').exists():
    out=delegate(args); profiles=json.loads(out.stdout)
    rn=text('profile-root-name','root'); profiles[0]['devices'][rn].update(obj('profile-extra.json',{}))
    print(json.dumps(profiles)); sys.exit(out.returncode)
if args[:1] == ['query']:
    url=next((a for a in args if a.startswith('/1.0')), '')
    path=urlsplit(url).path
    if path.startswith('/1.0/projects/'):
        emit(obj('project.json',{'config':{'features.profiles':'false','features.images':'false','features.storage.volumes':'true'}}))
    if path.startswith('/1.0/storage-pools/'):
        parts=path.split('/'); pool=parts[3]; tail='/'.join(parts[4:]); f=fault(pool)
        if f=='pool-offline': emit({},500)
        if f=='pool-missing': emit({},404)
        if f=='volumes-denied' and 'volumes' in tail: emit({},403)
        if tail=='': emit(obj('pool.json',{'driver':'dir','status':'Created','config':{}}))
        if tail=='resources':
            if text('fail-resources')==pool: emit({},500)
            emit(obj('resources.json',{'space':{'total':1000*(1<<30),'used':800*(1<<30)}}))
        if tail=='volumes/custom' and 'POST' in args:
            body=json.loads(args[args.index('-d')+1]); mode=text('create-mode')
            if mode=='denied': emit({},403)
            if marker(pool).exists(): emit({},409)
            volume={k:body[k] for k in ['name','type','content_type','config']}
            if mode.startswith('conflict'): volume['config']['user.wssp.storage-id']='a'*32
            marker(pool).write_text(json.dumps(volume))
            if mode=='conflict': (base/('file-'+pool)).write_text('wssp-storage-v1\n'+'a'*32+'\n')
            if mode=='ambiguous': sys.exit(1)
            emit({},409 if mode.startswith('conflict') else 200)
        if tail=='volumes/custom/wssp-pool-marker':
            if f=='missing-volume': emit({},404)
            if not marker(pool).exists(): emit({},404)
            emit(json.loads(marker(pool).read_text()))
        if tail=='volumes':
            roots=obj('volumes.json',[])
            if ((base/'launched').exists() and not (base/'deleted-instance').exists()) or (base/'orphan').exists(): roots.append({'type':'virtual-machine','name':'wssp-sbx-sbx-1','config':{'size':text('disk-size','32GiB')}})
            if (base/'lose-during-census').exists(): (base/('fault-'+pool)).write_text('pool-offline')
            emit(roots)
        if tail.endswith('/state'):
            usage=obj('usage.json',{'usage':{'used':3*(1<<30),'total':32*(1<<30)}})
            if text('root-fault')=='volume-size': usage['usage']['total']=64*(1<<30)
            if text('root-fault')=='state-size-missing': usage['usage'].pop('total',None)
            if text('root-fault')=='swap-marker-after-state':
                m=json.loads(marker(pool).read_text()); m['config']['user.wssp.storage-id']='b'*32
                marker(pool).write_text(json.dumps(m))
                (base/('file-'+pool)).write_text('wssp-storage-v1\n'+'b'*32+'\n')
            if text('root-fault')=='pool-status-after-state':
                (base/'pool.json').write_text(json.dumps({'driver':'dir','status':'Unavailable','config':{}}))
            if text('root-fault')=='resources-fail-after-state':
                (base/'fail-resources').write_text(pool)
            emit(usage)
        if tail.startswith('volumes/virtual-machine/'):
            size=text('disk-size','32GiB')
            if text('root-fault')=='volume-size': size='64GiB'
            emit({'name':parts[-1],'type':'virtual-machine','content_type':'block','config':{}})
    # Delegate the real binding/readiness/network shims, then supply root evidence.
    # Avoid --project for query, which Incus forbids.
    out=subprocess.run([str(base/'delegate'),*args],capture_output=True)
    try:
        envelope=json.loads(out.stdout)
        if path.startswith('/1.0/instances/') and '/state' not in path and envelope.get('type')=='sync' and (base/'disk-size').exists():
            m=envelope['metadata']; rn=text('profile-root-name','root'); pool=text('disk-pool'); size=text('disk-size')
            r={'type':'disk','path':'/','pool':pool,'size':size}
            m['devices'][rn]=dict(r); m['expanded_devices'][rn]=dict(r)
            f=text('root-fault')
            if f=='effective-pool': m['expanded_devices'][rn]['pool']='wrong'
            if f=='effective-size': m['expanded_devices'][rn]['size']='64GiB'
            if f=='local-pool': m['devices'][rn]['pool']='wrong'
            if f=='local-size': m['devices'][rn]['size']='64GiB'
            if f=='local-missing': del m['devices'][rn]
            if f=='root-source': m['expanded_devices'][rn]['source']='/host/path'
            print(json.dumps(envelope)); sys.exit(out.returncode)
    except (ValueError,KeyError): pass
    sys.stdout.buffer.write(out.stdout); sys.stderr.buffer.write(out.stderr); sys.exit(out.returncode)
if args[:4]==['storage','volume','file','pull']:
    pool=args[4]; f=fault(pool)
    if f=='missing-file-751':
        print('Error: file does not exist', file=sys.stderr); sys.exit(1)
    if text('root-fault')=='missing-file' or f=='missing-file':
        print('Error: open /storage-id: no such file or directory', file=sys.stderr); sys.exit(1)
    if f=='file-denied':
        print('Error: permission denied', file=sys.stderr); sys.exit(1)
    if f=='file-flood': print('x'*4096); sys.exit(0)
    if f=='file-timeout': time.sleep(30); sys.exit(1)
    content=text('file-'+pool)
    if f=='malformed-file': content='invalid'
    if f=='different-file': content='wssp-storage-v1\n'+'b'*32+'\n'
    if f=='metadata-swap':
        m=json.loads(marker(pool).read_text()); m['config']['user.changed']=str(int(m['config'].get('user.changed','0'))+1); marker(pool).write_text(json.dumps(m))
    if not content: sys.exit(1)
    sys.stdout.write(content); sys.exit(0)
if args[:4]==['storage','volume','file','push']:
    if text('create-mode')=='push-denied': sys.exit(1)
    assert args[4:7]==['--mode','0600','-']
    (base/('file-'+args[7])).write_bytes(sys.stdin.buffer.read()); sys.exit(0)
if args[:1]==['init'] and '--storage' in args:
    pool=args[args.index('--storage')+1]; spec=args[args.index('--device')+1]
    (base/'disk-pool').write_text(pool); (base/'disk-size').write_text(spec.split('size=')[1])
    if (base/'native-failure').exists(): (base/'orphan').write_text(''); sys.exit(1)
    args=args[:]; i=args.index('--storage'); del args[i:i+2]; i=args.index('--device'); del args[i:i+2]
# Preserve live helper stdin/stdout handshakes rather than buffering them.
os.execv(str(base/'delegate'), [str(base/'delegate'),'--project',project,*args])
"#;

#[test]
fn storage_profile_root_extras_fail_before_vm_or_network_effects() {
    for extra in [
        json!({"source":"/host"}),
        json!({"readonly":"true"}),
        json!({"recursive":"true"}),
        json!({"shift":"true"}),
    ] {
        let (runtime, log) = fixture();
        let root = root(&runtime, "pool-a");
        write_json(&log, "profile-extra.json", extra);
        fs::write(&log, "").unwrap();
        assert!(
            runtime
                .create_sandbox_on_storage(
                    &CreateSandboxRequest::for_test("sbx-1", "create"),
                    &root
                )
                .is_err()
        );
        no_mutation(&log);
        assert!(!log.parent().unwrap().join("launched").exists());
    }
}

#[test]
fn storage_late_drift_is_rechecked_at_locked_adoption_and_running_completion() {
    for phase in ["before_existing_adoption", "before_existing_start"] {
        let (mut runtime, log) = fixture();
        let root = root(&runtime, "pool-a");
        let request = CreateSandboxRequest::for_test("sbx-1", "create");
        runtime.create_sandbox_on_storage(&request, &root).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        runtime.client_mut().create_barrier = Some((phase, barrier.clone()));
        let worker = std::thread::spawn(move || runtime.create_sandbox_on_storage(&request, &root));
        barrier.wait();
        fs::write(log.parent().unwrap().join("root-fault"), "volume-size").unwrap();
        fs::write(&log, "").unwrap();
        barrier.wait();
        assert_eq!(
            worker.join().unwrap().unwrap_err().code,
            sandbox_protocol::SandboxErrorCode::VmSizeMismatch
        );
        no_mutation(&log);
    }
}

#[test]
fn storage_delete_remains_available_for_size_conflict_but_requires_root_and_network_absence() {
    for orphan in [false, true] {
        let (runtime, log) = fixture();
        let root = root(&runtime, "pool-a");
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        runtime.create_sandbox_on_storage(&req, &root).unwrap();
        fs::write(log.parent().unwrap().join("root-fault"), "volume-size").unwrap();
        if orphan {
            fs::write(log.parent().unwrap().join("orphan"), "").unwrap();
        }
        let kill = crate::KillSandboxRequest {
            template_fingerprint: req.template_digest,
            sandbox_id: req.sandbox_id,
            instance_name: req.instance_name.clone(),
            operation_id: "destroy".into(),
            idempotency_key: "destroy".into(),
        };
        let result = runtime.kill_sandbox_on_storage(&kill, &root);
        assert_eq!(result.is_err(), orphan, "{result:?}");
        assert_eq!(
            runtime.prove_root_absent(&root, &req.instance_name).is_ok(),
            !orphan
        );
    }
}

/// Root growth runs once per create, as guest root, against the create's
/// own root disk; a root that did not grow fails the create with its typed
/// readiness reason, and the warm reconnect never runs it.
#[test]
fn storage_create_grows_the_root_to_its_disk_and_fails_typed_when_it_did_not() {
    use sandbox_protocol::{ReadinessFailureReason, SandboxErrorCode};
    let (runtime, log) = fixture();
    let statedir = log.parent().unwrap().to_path_buf();
    let disk_root = root(&runtime, "pool-a");
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    runtime.create_sandbox_on_storage(&req, &disk_root).unwrap();
    let disk = u64::from(disk_root.disk_gi_b) * GIB_BYTES;
    assert_eq!(
        fs::read_to_string(statedir.join("root-log")).unwrap(),
        format!("grow {disk}\n")
    );
    runtime
        .reconnect_sandbox_on_storage(&reconnect(&req), &disk_root)
        .unwrap();
    assert_eq!(
        fs::read_to_string(statedir.join("root-log")).unwrap(),
        format!("grow {disk}\n"),
        "reconnect never grows"
    );
    // Allocation recovery of the create (its key) re-runs the check, and a
    // root that is not (or no longer) grown fails it; other queries never run it.
    fs::write(
        statedir.join("root-verdict"),
        format!("{disk} 8589934592 8588886016 ext4 8588886016 partition 8300000000"),
    )
    .unwrap();
    assert!(
        runtime
            .query_sandbox("sbx-1", None, Some(&req.template_digest))
            .is_ok()
    );
    let recovered = runtime
        .query_sandbox(
            "sbx-1",
            Some(&req.idempotency_key),
            Some(&req.template_digest),
        )
        .unwrap_err();
    assert_eq!(
        recovered.readiness_reason(),
        Some(ReadinessFailureReason::RootDiskNotGrown)
    );
    fs::remove_file(statedir.join("root-verdict")).unwrap();

    let (runtime, log) = fixture();
    let statedir = log.parent().unwrap().to_path_buf();
    let root2 = root(&runtime, "pool-a");
    // An 8 GiB image root that never grew on the disk.
    fs::write(
        statedir.join("root-verdict"),
        format!("{disk} 8589934592 8588886016 ext4 8588886016 partition 8300000000"),
    )
    .unwrap();
    let error = runtime.create_sandbox_on_storage(&req, &root2).unwrap_err();
    assert_eq!(error.code, SandboxErrorCode::GuestUnavailable);
    assert_eq!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::RootDiskNotGrown)
    );
}

/// Budget exhaustion during root growth (including the default 120 s readiness
/// budget, which is shorter than the 150 s `ROOT_GROW_DEADLINE`) surfaces as
/// `agent_timeout`, never `root_disk_not_grown`. Uses a stepped readiness clock
/// and deterministic fake helper hook (no wall-clock sleeps).
#[test]
fn root_grow_budget_timeout_reports_agent_timeout() {
    use super::client::TestRootHelperExecHook;
    use crate::RuntimeError;
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    use std::sync::{Arc, Mutex};

    for (budget, expected_helper_arg) in [
        (Duration::from_secs(120), "115"),
        (Duration::from_secs(10), "5"),
    ] {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        runtime.client_mut().agent_timeout = budget;
        let clock = Arc::new(Mutex::new(Instant::now()));
        runtime.client_mut().readiness_clock = Some(clock.clone());
        let seen = Arc::new(Mutex::new(None));
        runtime.client_mut().root_grow_exec_hook = Some(TestRootHelperExecHook(Arc::new({
            let clock = clock.clone();
            let seen = seen.clone();
            move |argv, deadline| {
                *seen.lock().unwrap() = Some((
                    argv.get(6).cloned().unwrap_or_default(),
                    argv.get(9).cloned().unwrap_or_default(),
                    deadline,
                ));
                *clock.lock().unwrap() += deadline;
                Err(RuntimeError::new(SandboxErrorCode::Timeout, "budget exhausted").into())
            }
        })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err("budget exhaustion during root grow must fail");
        assert_eq!(
            seen.lock().unwrap().as_ref(),
            Some(&("grow".to_string(), expected_helper_arg.to_string(), budget)),
            "{budget:?}"
        );
        assert_eq!(
            err.code,
            SandboxErrorCode::GuestUnavailable,
            "{budget:?}: {err}"
        );
        assert_eq!(
            err.readiness_reason(),
            Some(R::AgentTimeout),
            "{budget:?}: {err}"
        );
    }
}

/// Slow preparation (`pre::bound`) or spawn/admission (`admit_guest_spawn`)
/// consuming the margin above `ROOT_GROW_DEADLINE` (155 s budget minus 10 s =
/// 145 s remaining) re-derives the helper argv budget (for prep) and the
/// post-spawn wait deadline and attributes a timeout to `agent_timeout`, not
/// `root_disk_not_grown`. Full budget exhaustion during preparation never
/// spawns the helper and fails `agent_timeout`.
#[test]
fn root_grow_prep_and_admission_consuming_margin_reports_agent_timeout() {
    use super::client::{TestGuestSpawnHook, TestRootHelperExecHook, TestRootHelperPrepHook};
    use crate::RuntimeError;
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    use std::sync::{Arc, Mutex};

    // 1. Margin consumed during preparation: 155 s budget, 10 s prep -> 145 s <= 150 s.
    {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        runtime.client_mut().agent_timeout = Duration::from_secs(155);
        let clock = Arc::new(Mutex::new(Instant::now()));
        runtime.client_mut().readiness_clock = Some(clock.clone());
        runtime.client_mut().root_grow_prep_hook = Some(TestRootHelperPrepHook(Arc::new({
            let clock = clock.clone();
            move || {
                *clock.lock().unwrap() += Duration::from_secs(10);
                Ok(())
            }
        })));
        let seen = Arc::new(Mutex::new(None));
        runtime.client_mut().root_grow_exec_hook = Some(TestRootHelperExecHook(Arc::new({
            let clock = clock.clone();
            let seen = seen.clone();
            move |argv, deadline| {
                *seen.lock().unwrap() = Some((argv.get(9).cloned().unwrap_or_default(), deadline));
                *clock.lock().unwrap() += deadline;
                Err(RuntimeError::new(SandboxErrorCode::Timeout, "budget exhausted").into())
            }
        })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err("budget cut after slow prep must fail");
        assert_eq!(
            seen.lock().unwrap().as_ref(),
            Some(&("140".to_string(), Duration::from_secs(145))),
            "helper argv and wait deadline must use post-prep remaining budget"
        );
        assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
        assert_eq!(err.readiness_reason(), Some(R::AgentTimeout), "{err}");
    }

    // 2. Margin consumed during spawn/admission: 155 s budget, 0 s prep (argv
    // gets 150 - 5 = 145), 10 s admission -> post-spawn wait is 145 s <= 150 s.
    {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        runtime.client_mut().agent_timeout = Duration::from_secs(155);
        let clock = Arc::new(Mutex::new(Instant::now()));
        runtime.client_mut().readiness_clock = Some(clock.clone());
        runtime.client_mut().guest_spawn_hook = Some(TestGuestSpawnHook(Arc::new({
            let clock = clock.clone();
            move |command, admitted| {
                if admitted
                    && command
                        .get_args()
                        .any(|arg| arg == super::root_grow::ROOT_GROW_HELPER)
                {
                    *clock.lock().unwrap() += Duration::from_secs(10);
                }
            }
        })));
        let seen = Arc::new(Mutex::new(None));
        runtime.client_mut().root_grow_exec_hook = Some(TestRootHelperExecHook(Arc::new({
            let clock = clock.clone();
            let seen = seen.clone();
            move |argv, deadline| {
                *seen.lock().unwrap() = Some((argv.get(9).cloned().unwrap_or_default(), deadline));
                *clock.lock().unwrap() += deadline;
                Err(RuntimeError::new(SandboxErrorCode::Timeout, "budget exhausted").into())
            }
        })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err("budget cut after slow spawn/admission must fail");
        assert_eq!(
            seen.lock().unwrap().as_ref(),
            Some(&("145".to_string(), Duration::from_secs(145))),
            "post-spawn wait must use reduced remaining budget, not 150 s"
        );
        assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
        assert_eq!(err.readiness_reason(), Some(R::AgentTimeout), "{err}");
    }

    // 3. Preparation exhausts the entire budget -> helper never invoked, AgentTimeout.
    {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        runtime.client_mut().agent_timeout = Duration::from_secs(155);
        let clock = Arc::new(Mutex::new(Instant::now()));
        runtime.client_mut().readiness_clock = Some(clock.clone());
        runtime.client_mut().root_grow_prep_hook = Some(TestRootHelperPrepHook(Arc::new({
            let clock = clock.clone();
            move || {
                *clock.lock().unwrap() += Duration::from_secs(155);
                Ok(())
            }
        })));
        runtime.client_mut().root_grow_exec_hook =
            Some(TestRootHelperExecHook(Arc::new(|argv, deadline| {
                panic!("helper must not spawn once budget expired in prep: {argv:?} {deadline:?}")
            })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err("exhausted prep budget must fail");
        assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
        assert_eq!(err.readiness_reason(), Some(R::AgentTimeout), "{err}");
    }
}

/// A root-grow helper that hangs past its own 150 s `ROOT_GROW_DEADLINE` while
/// readiness budget still remains keeps `root_disk_not_grown` (`no_record`).
#[test]
fn root_grow_own_deadline_hang_with_budget_left_keeps_root_disk_not_grown() {
    use super::client::TestRootHelperExecHook;
    use super::root_grow::ROOT_GROW_DEADLINE;
    use crate::RuntimeError;
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    use std::sync::{Arc, Mutex};

    let (mut runtime, _) = fixture();
    let disk_root = root(&runtime, "pool-a");
    runtime.client_mut().agent_timeout = Duration::from_secs(300);
    let clock = Arc::new(Mutex::new(Instant::now()));
    runtime.client_mut().readiness_clock = Some(clock.clone());
    let seen = Arc::new(Mutex::new(None));
    runtime.client_mut().root_grow_exec_hook = Some(TestRootHelperExecHook(Arc::new({
        let clock = clock.clone();
        let seen = seen.clone();
        move |argv, deadline| {
            *seen.lock().unwrap() = Some((argv.get(9).cloned().unwrap_or_default(), deadline));
            // Helper hung for its full 150 s allowance; 150 s of budget remain.
            *clock.lock().unwrap() += deadline;
            Err(RuntimeError::new(SandboxErrorCode::Timeout, "helper hung").into())
        }
    })));
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    let err = runtime
        .create_sandbox_on_storage(&req, &disk_root)
        .expect_err("own-deadline hang must fail");
    assert_eq!(
        seen.lock().unwrap().as_ref(),
        Some(&("145".to_string(), ROOT_GROW_DEADLINE))
    );
    assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
    assert_eq!(err.readiness_reason(), Some(R::RootDiskNotGrown), "{err}");
    assert!(err.message.contains("no_record"), "{err}");
}

/// Allocation recovery (`query_sandbox` with a create key) has no readiness
/// loop: a root-grow timeout (even when `agent_timeout <= ROOT_GROW_DEADLINE`
/// or pre-spawn) must keep `GuestUnavailable` / `RootDiskNotGrown` (`no_record`)
/// so interrupted creates preserve immediate readiness cleanup.
#[test]
fn root_grow_recovery_timeout_keeps_root_disk_not_grown() {
    use super::client::{TestRootHelperExecHook, TestRootHelperPrepHook};
    use crate::RuntimeError;
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    use std::sync::Arc;

    let (mut runtime, _) = fixture();
    let disk_root = root(&runtime, "pool-a");
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    runtime.create_sandbox_on_storage(&req, &disk_root).unwrap();
    runtime.client_mut().agent_timeout = Duration::from_secs(10);

    // 1. Issued timeout in allocation recovery.
    runtime.client_mut().root_grow_exec_hook =
        Some(TestRootHelperExecHook(Arc::new(|argv, deadline| {
            assert_eq!(argv.get(6).map(String::as_str), Some("grow"));
            assert_eq!(argv.get(9).map(String::as_str), Some("5"));
            assert_eq!(deadline, Duration::from_secs(10));
            Err(RuntimeError::new(SandboxErrorCode::Timeout, "recovery timeout").into())
        })));
    let err = runtime
        .query_sandbox(
            &req.sandbox_id,
            Some(&req.idempotency_key),
            Some(&req.template_digest),
        )
        .expect_err("issued recovery root-grow timeout must fail");
    assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
    assert_eq!(err.readiness_reason(), Some(R::RootDiskNotGrown), "{err}");
    assert!(err.message.contains("no_record"), "{err}");

    // 2. Pre-spawn (`NotIssued`) timeout in allocation recovery.
    runtime.client_mut().root_grow_prep_hook = Some(TestRootHelperPrepHook(Arc::new(|| {
        Err(RuntimeError::new(
            SandboxErrorCode::Timeout,
            "recovery preflight timeout",
        ))
    })));
    runtime.client_mut().root_grow_exec_hook =
        Some(TestRootHelperExecHook(Arc::new(|argv, deadline| {
            panic!("helper must not run after preflight timeout: {argv:?} {deadline:?}")
        })));
    let err = runtime
        .query_sandbox(
            &req.sandbox_id,
            Some(&req.idempotency_key),
            Some(&req.template_digest),
        )
        .expect_err("pre-spawn recovery root-grow timeout must fail");
    assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
    assert_eq!(err.readiness_reason(), Some(R::RootDiskNotGrown), "{err}");
    assert!(err.message.contains("no_record"), "{err}");
}

/// Permit revocation (`admit_guest_spawn` -> `UnknownOutcome`) and explicit
/// `Cancelled` during root growth keep their retryable codes on both readiness
/// creates and allocation recovery.
#[test]
fn root_grow_cancellation_keeps_retryable_code() {
    use super::client::{TestRootHelperExecHook, TestRootHelperPrepHook};
    use crate::RuntimeError;
    use sandbox_protocol::SandboxErrorCode;
    use std::sync::Arc;

    // 1. Pre-spawn permit revocation during create readiness -> UnknownOutcome.
    {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        let permit = Arc::new(crate::RuntimePermit::default());
        runtime.client_mut().cancelled = Some(permit.clone());
        runtime.client_mut().root_grow_prep_hook = Some(TestRootHelperPrepHook(Arc::new({
            let permit = permit.clone();
            move || {
                permit.revoke();
                Ok(())
            }
        })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err("pre-spawn cancelled create must fail");
        assert_eq!(err.code, SandboxErrorCode::UnknownOutcome, "{err}");
    }

    // 2. Explicit `Cancelled` during create readiness -> Cancelled.
    {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        runtime.client_mut().root_grow_exec_hook =
            Some(TestRootHelperExecHook(Arc::new(|_, _| {
                Err(RuntimeError::new(SandboxErrorCode::Cancelled, "cancelled").into())
            })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err("cancelled create must fail");
        assert_eq!(err.code, SandboxErrorCode::Cancelled, "{err}");
    }

    // 3. Explicit `Cancelled` during allocation recovery -> Cancelled.
    {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        runtime.create_sandbox_on_storage(&req, &disk_root).unwrap();
        runtime.client_mut().root_grow_exec_hook =
            Some(TestRootHelperExecHook(Arc::new(|_, _| {
                Err(RuntimeError::new(SandboxErrorCode::Cancelled, "cancelled").into())
            })));
        let err = runtime
            .query_sandbox(
                &req.sandbox_id,
                Some(&req.idempotency_key),
                Some(&req.template_digest),
            )
            .expect_err("cancelled recovery must fail");
        assert_eq!(err.code, SandboxErrorCode::Cancelled, "{err}");
    }
}

/// Spawn budget for a complete first create and a stopped -> start reconnect.
/// Setup/stop work is excluded; pool enrollment is excluded.
#[test]
fn create_and_cold_reconnect_spawn_counts() {
    fn counts(log: &Path, label: &str, bound: usize) {
        let text = fs::read_to_string(log).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert!(
            !lines.iter().any(|line| line.starts_with("monitor ")),
            "first probe answered: {label} must not spawn a monitor"
        );
        let init = lines.iter().position(|l| l.starts_with("init "));
        let start = lines.iter().position(|l| l.starts_with("start ")).unwrap();
        let pre = init.unwrap_or(start);
        let preparing = start - pre;
        let readiness = lines.len() - start - 1;
        eprintln!(
            "SPAWN_COUNT {label}: total={} pre-init/start={pre} init-to-start={preparing} readiness={readiness} start=1",
            lines.len()
        );
        assert!(lines.len() <= bound, "{label}: {} > {bound}", lines.len());
    }
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    let request = super::shim_tests::create_req();
    fs::write(&log, "").unwrap();
    runtime
        .create_sandbox_on_storage(&request, &root)
        .expect("create");
    // 137 + 5 for the SSH readiness step (its own enforcement-verified
    // section: 4 reads, plus the helper exec) + 1 for the conditional-query
    // CLI check in egress_support.
    counts(&log, "create", 143);
    runtime
        .stop_sandbox(&crate::StopSandboxRequest {
            template_fingerprint: request.template_digest.clone(),
            sandbox_id: request.sandbox_id.clone(),
            instance_name: request.instance_name.clone(),
            operation_id: "stop".into(),
            idempotency_key: "stop".into(),
        })
        .expect("stop");
    fs::write(&log, "").unwrap();
    runtime
        .reconnect_sandbox_on_storage(&reconnect(&request), &root)
        .expect("cold reconnect");
    counts(&log, "cold-reconnect", 135);
}

#[test]
fn dedup_storage_brackets_root_reads_with_health_and_project_checks_at_both_ends() {
    fn assert_order(log: &Path, expected: &[&str]) {
        let text = fs::read_to_string(log).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), expected.len(), "{text}");
        for (line, fragment) in lines.iter().zip(expected) {
            assert!(line.contains(fragment), "expected {fragment}: {text}");
        }
        assert_eq!(text.matches("/1.0/projects/").count(), 2, "{text}");
    }
    let (runtime, log) = fixture();
    let root = root(&runtime, "pool-a");
    let request = super::shim_tests::create_req();
    runtime.create_sandbox_on_storage(&request, &root).unwrap();
    let project = "/1.0/projects/default?project=default";
    let marker = "/volumes/custom/wssp-pool-marker?";
    let file = "storage volume file pull pool-a wssp-pool-marker/storage-id -";
    let pool = "/1.0/storage-pools/pool-a?";
    let resources = "/1.0/storage-pools/pool-a/resources?";
    fs::write(&log, "").unwrap();
    runtime.observe_storage_pool(&root.pool).unwrap();
    // Main's observation is unchanged: both public marker reads check the
    // project, with pool status/driver/resources between them.
    assert_order(
        &log,
        &[
            project, marker, file, marker, pool, resources, project, marker, file, marker,
        ],
    );
    fs::write(&log, "").unwrap();
    runtime
        .client()
        .verify_root_disk(&request.instance_name, &root)
        .unwrap();
    assert_order(
        &log,
        &[
            project,
            marker,
            file,
            marker,
            pool,
            resources,
            "/1.0/instances/wssp-sbx-sbx-1?",
            "/volumes/virtual-machine/wssp-sbx-sbx-1?",
            "/volumes/virtual-machine/wssp-sbx-sbx-1/state?",
            pool,
            resources,
            project,
            marker,
            file,
            marker,
        ],
    );
    fs::write(
        log.parent().unwrap().join("root-fault"),
        "swap-marker-after-state",
    )
    .unwrap();
    let error = runtime
        .client()
        .verify_root_disk(&request.instance_name, &root)
        .unwrap_err();
    assert_eq!(error.code, sandbox_protocol::SandboxErrorCode::Internal);
}

#[test]
fn dedup_storage_refuses_closing_health_failure_with_readable_unchanged_marker() {
    for fault in ["pool-status-after-state", "resources-fail-after-state"] {
        let (runtime, log) = fixture();
        let root = root(&runtime, "pool-a");
        let request = super::shim_tests::create_req();
        runtime.create_sandbox_on_storage(&request, &root).unwrap();
        fs::write(&log, "").unwrap();
        fs::write(log.parent().unwrap().join("root-fault"), fault).unwrap();
        let error = runtime
            .client()
            .verify_root_disk(&request.instance_name, &root)
            .expect_err("closing pool health must remain mandatory");
        let text = fs::read_to_string(&log).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert!(
            lines[8].contains("/volumes/virtual-machine/wssp-sbx-sbx-1/state?"),
            "{text}"
        );
        assert!(lines[9].contains("/1.0/storage-pools/pool-a?"), "{text}");
        assert_eq!(
            lines.len(),
            if fault == "pool-status-after-state" {
                10
            } else {
                11
            },
            "{text}"
        );
        assert_eq!(
            runtime.client().read_storage_marker("pool-a").unwrap(),
            root.pool,
            "the health failure is independent of marker readability: {fault}"
        );
        // The unchanged public observer rejects this same unhealthy pool with
        // main's existing code, failure evidence, message and storage reason.
        let observation_error = runtime.observe_storage_pool(&root.pool).unwrap_err();
        assert_eq!(error, observation_error, "{fault}");
        assert_eq!(
            error.code,
            sandbox_protocol::SandboxErrorCode::Internal,
            "{fault}"
        );
        assert_eq!(error.storage_reason(), None, "{fault}");
        no_mutation(&log);
    }
}

#[test]
fn dedup_create_rechecks_pool_marker_after_init_before_start() {
    use sandbox_protocol::{OperationState, SandboxErrorCode};
    use std::sync::{Arc, Barrier};

    for fault in ["missing-file", "different-file"] {
        let (mut runtime, log) = fixture();
        let root = root(&runtime, "pool-a");
        let request = super::shim_tests::create_req();
        let barrier = Arc::new(Barrier::new(2));
        runtime.client_mut().create_barrier = Some(("before_start", barrier.clone()));
        fs::write(&log, "").unwrap();
        let worker = std::thread::spawn(move || runtime.create_sandbox_on_storage(&request, &root));
        barrier.wait();
        let before = fs::read_to_string(&log).unwrap();
        assert!(before.contains("/volumes/virtual-machine/wssp-sbx-sbx-1/state"));
        assert!(
            before.contains("config device add"),
            "post-init root check precedes NIC setup"
        );
        fs::write(log.parent().unwrap().join("fault-pool-a"), fault).unwrap();
        barrier.wait();
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::Internal, "{fault}: {error:?}");
        assert_eq!(
            error.state(),
            OperationState::UnknownOutcome,
            "init was issued"
        );
        assert_eq!(
            error.storage_reason(),
            (fault == "missing-file")
                .then_some(sandbox_protocol::capacity_v11::StorageReason::Missing),
            "{fault}: {error:?}"
        );
        assert!(
            !log_invoked(&log, "start"),
            "{fault}: start must remain unissued"
        );
    }
}

/// SSH identity (cloud-init-off images): checked once per create, after the
/// root growth, as guest root; a guest still short of complete host keys or
/// an active boot-enabled sshd fails the create typed
/// `ssh_identity_incomplete`; allocation recovery of the create re-runs it;
/// reconnects and other queries never do.
#[test]
fn storage_create_requires_ssh_identity_and_fails_typed_without_it() {
    use super::ssh_ready::SSH_READY_DEADLINE;
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    let (runtime, log) = fixture();
    let statedir = log.parent().unwrap().to_path_buf();
    let disk_root = root(&runtime, "pool-a");
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    runtime.create_sandbox_on_storage(&req, &disk_root).unwrap();
    let budget = SSH_READY_DEADLINE.as_secs() - 5;
    let checks = || fs::read_to_string(statedir.join("ssh-log")).unwrap_or_default();
    // `check` with the helper budget (bounded by the readiness budget too).
    let first = checks();
    assert_eq!(first.lines().count(), 1, "{first}");
    assert!(first.starts_with("check "), "{first}");
    let helper_budget: u64 = first.trim().rsplit(' ').next().unwrap().parse().unwrap();
    assert!((1..=budget).contains(&helper_budget), "{first}");
    // After the root growth: the shim logs execs in order.
    let invoked = fs::read_to_string(&log).unwrap();
    let grow_at = invoked.find("wssp root-grow-helper").unwrap();
    let ssh_at = invoked.find("wssp ssh-ready-helper").unwrap();
    assert!(grow_at < ssh_at, "the root helper runs first");
    runtime
        .reconnect_sandbox_on_storage(&reconnect(&req), &disk_root)
        .unwrap();
    assert_eq!(checks(), first, "reconnect never checks");
    fs::write(statedir.join("ssh-verdict"), "keys").unwrap();
    assert!(
        runtime
            .query_sandbox("sbx-1", None, Some(&req.template_digest))
            .is_ok(),
        "a plain query never checks"
    );
    assert_eq!(checks(), first);
    let recovered = runtime
        .query_sandbox(
            "sbx-1",
            Some(&req.idempotency_key),
            Some(&req.template_digest),
        )
        .unwrap_err();
    assert_eq!(recovered.code, SandboxErrorCode::GuestUnavailable);
    assert_eq!(recovered.readiness_reason(), Some(R::SshIdentityIncomplete));
    assert!(recovered.message.contains("host_keys"), "{recovered}");
    assert_eq!(checks().lines().count(), 2);

    for (verdict, label) in [
        ("keys", "host_keys"),
        ("sshd", "sshd_inactive"),
        ("error", "check_failed"),
        ("garbage", "no_record"),
    ] {
        let (runtime, log) = fixture();
        let statedir = log.parent().unwrap().to_path_buf();
        let root2 = root(&runtime, "pool-a");
        fs::write(statedir.join("ssh-verdict"), verdict).unwrap();
        let error = runtime.create_sandbox_on_storage(&req, &root2).unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::GuestUnavailable, "{verdict}");
        assert_eq!(
            error.readiness_reason(),
            Some(R::SshIdentityIncomplete),
            "{verdict}"
        );
        assert!(error.message.contains(label), "{verdict}: {error}");
    }
    // An image without the marker (`skip`) or without sshd (`none`) is ready.
    for verdict in ["skip", "none"] {
        let (runtime, log) = fixture();
        let root3 = root(&runtime, "pool-a");
        fs::write(log.parent().unwrap().join("ssh-verdict"), verdict).unwrap();
        runtime.create_sandbox_on_storage(&req, &root3).unwrap();
    }
}

/// Budget: the step draws on the shared readiness budget like the root
/// growth. A helper that reports sshd (or keys) still short when its budget
/// ends is `ssh_identity_incomplete`; a hang past its own deadline with
/// budget left too (`no_record`); a readiness budget that runs out before
/// any record is `agent_timeout`; fences and cancellation keep their codes.
#[test]
fn ssh_ready_budget_exhaustion_is_typed() {
    use super::client::IncusCommandOutput;
    use super::client::TestRootHelperExecHook;
    use super::ssh_ready::SSH_READY_DEADLINE;
    use crate::RuntimeError;
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    use std::sync::{Arc, Mutex};

    type Outcome = fn(&str) -> Result<IncusCommandOutput, RuntimeError>;
    let record: Outcome = |nonce| {
        Ok(IncusCommandOutput {
            stdout: String::new(),
            stderr: format!("WSSP_SSH {nonce} sshd\n"),
            exit_code: 0,
        })
    };
    let late: Outcome = |nonce| {
        Ok(IncusCommandOutput {
            stdout: String::new(),
            stderr: format!("WSSP_SSH {nonce} late\n"),
            exit_code: 0,
        })
    };
    let timeout: Outcome = |_| Err(RuntimeError::new(SandboxErrorCode::Timeout, "cut"));
    let cancelled: Outcome = |_| Err(RuntimeError::new(SandboxErrorCode::Cancelled, "cancelled"));
    for (name, budget, outcome, argv_budget, wait, code, reason, label) in [
        // The readiness budget (120 s default) outlasts the helper's 90 s:
        // its own deadline bounds it, the record says sshd never came up.
        (
            "own-deadline-record",
            Duration::from_secs(300),
            record,
            "85",
            SSH_READY_DEADLINE,
            SandboxErrorCode::GuestUnavailable,
            Some(R::SshIdentityIncomplete),
            "sshd_inactive",
        ),
        // A short readiness budget bounds it; the helper still reports in time.
        (
            "budget-record",
            Duration::from_secs(10),
            record,
            "5",
            Duration::from_secs(10),
            SandboxErrorCode::GuestUnavailable,
            Some(R::SshIdentityIncomplete),
            "sshd_inactive",
        ),
        // Nothing observed before the readiness budget ended (a healthy
        // guest's tools that never got time): the budget, not the image.
        (
            "budget-late",
            Duration::from_secs(10),
            late,
            "5",
            Duration::from_secs(10),
            SandboxErrorCode::GuestUnavailable,
            Some(R::AgentTimeout),
            "",
        ),
        // Nothing observed within its own deadline with budget left.
        (
            "own-deadline-late",
            Duration::from_secs(300),
            late,
            "85",
            SSH_READY_DEADLINE,
            SandboxErrorCode::GuestUnavailable,
            Some(R::SshIdentityIncomplete),
            "no_observation",
        ),
        // Hung past its own deadline with budget left: no record.
        (
            "own-deadline-hang",
            Duration::from_secs(300),
            timeout,
            "85",
            SSH_READY_DEADLINE,
            SandboxErrorCode::GuestUnavailable,
            Some(R::SshIdentityIncomplete),
            "no_record",
        ),
        // The readiness budget cut the exec before any record.
        (
            "budget-hang",
            Duration::from_secs(10),
            timeout,
            "5",
            Duration::from_secs(10),
            SandboxErrorCode::GuestUnavailable,
            Some(R::AgentTimeout),
            "",
        ),
        (
            "cancelled",
            Duration::from_secs(300),
            cancelled,
            "85",
            SSH_READY_DEADLINE,
            SandboxErrorCode::Cancelled,
            None,
            "",
        ),
    ] {
        let (mut runtime, _) = fixture();
        let disk_root = root(&runtime, "pool-a");
        runtime.client_mut().agent_timeout = budget;
        let clock = Arc::new(Mutex::new(Instant::now()));
        runtime.client_mut().readiness_clock = Some(clock.clone());
        let seen = Arc::new(Mutex::new(None));
        runtime.client_mut().ssh_ready_exec_hook = Some(TestRootHelperExecHook(Arc::new({
            let clock = clock.clone();
            let seen = seen.clone();
            move |argv, deadline| {
                *seen.lock().unwrap() = Some((argv[6].clone(), argv[8].clone(), deadline));
                *clock.lock().unwrap() += deadline;
                outcome(&argv[7]).map_err(Into::into)
            }
        })));
        let req = CreateSandboxRequest::for_test("sbx-1", "create");
        let err = runtime
            .create_sandbox_on_storage(&req, &disk_root)
            .expect_err(name);
        assert_eq!(
            seen.lock().unwrap().as_ref(),
            Some(&("check".to_owned(), argv_budget.to_owned(), wait)),
            "{name}"
        );
        assert_eq!(err.code, code, "{name}: {err}");
        assert_eq!(err.readiness_reason(), reason, "{name}: {err}");
        assert!(err.message.contains(label), "{name}: {err}");
    }
}

/// Preparation that uses up the readiness budget never spawns the helper:
/// `agent_timeout`.
#[test]
fn ssh_ready_prep_exhausting_the_budget_is_agent_timeout() {
    use super::client::{TestRootHelperExecHook, TestRootHelperPrepHook};
    use sandbox_protocol::{ReadinessFailureReason as R, SandboxErrorCode};
    use std::sync::{Arc, Mutex};
    let (mut runtime, _) = fixture();
    let disk_root = root(&runtime, "pool-a");
    runtime.client_mut().agent_timeout = Duration::from_secs(155);
    let clock = Arc::new(Mutex::new(Instant::now()));
    runtime.client_mut().readiness_clock = Some(clock.clone());
    runtime.client_mut().ssh_ready_prep_hook = Some(TestRootHelperPrepHook(Arc::new({
        let clock = clock.clone();
        move || {
            *clock.lock().unwrap() += Duration::from_secs(155);
            Ok(())
        }
    })));
    runtime.client_mut().ssh_ready_exec_hook =
        Some(TestRootHelperExecHook(Arc::new(|argv, deadline| {
            panic!("helper must not spawn once budget expired in prep: {argv:?} {deadline:?}")
        })));
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    let err = runtime
        .create_sandbox_on_storage(&req, &disk_root)
        .expect_err("exhausted prep budget must fail");
    assert_eq!(err.code, SandboxErrorCode::GuestUnavailable, "{err}");
    assert_eq!(err.readiness_reason(), Some(R::AgentTimeout), "{err}");
}

/// A build VM's bootstrap readiness (raw upstream image, cloud-init on)
/// never runs the SSH check, at create or in its allocation recovery.
#[test]
fn bootstrap_readiness_never_runs_the_ssh_check() {
    use crate::ReadinessMode;
    let (runtime, log) = fixture();
    let statedir = log.parent().unwrap().to_path_buf();
    let disk_root = root(&runtime, "pool-a");
    let mut req = CreateSandboxRequest::for_test("sbx-1", "create");
    req.readiness = ReadinessMode::BuildBootstrap;
    fs::write(statedir.join("ssh-verdict"), "keys").unwrap();
    runtime.create_sandbox_on_storage(&req, &disk_root).unwrap();
    runtime
        .query_sandbox(
            "sbx-1",
            Some(&req.idempotency_key),
            Some(&req.template_digest),
        )
        .unwrap();
    assert!(!statedir.join("ssh-log").exists());
    assert!(statedir.join("root-log").exists(), "the root still grows");
}

/// A binding observation (`query_bound_presence`, what a stale-copy discard
/// uses) never runs a guest step: a bound running VM whose guest would fail
/// every create check is still present (so it can be destroyed), while the
/// create's allocation recovery (`query_sandbox` with the create key) does
/// run them and fails. A foreign binding keeps `IdempotencyConflict`.
#[test]
fn binding_presence_never_runs_guest_steps() {
    use sandbox_protocol::SandboxErrorCode;
    let (runtime, log) = fixture();
    let statedir = log.parent().unwrap().to_path_buf();
    let disk_root = root(&runtime, "pool-a");
    let req = CreateSandboxRequest::for_test("sbx-1", "create");
    runtime.create_sandbox_on_storage(&req, &disk_root).unwrap();
    fs::write(statedir.join("ssh-verdict"), "sshd").unwrap();
    fs::write(statedir.join("root-verdict"), "1 1 1 ext4 0 partition 1").unwrap();
    let helpers = || fs::read_to_string(&log).unwrap().matches("-helper").count();
    let before = helpers();
    assert!(
        runtime
            .query_bound_presence("sbx-1", &req.idempotency_key, Some(&req.template_digest))
            .unwrap()
    );
    assert_eq!(helpers(), before, "no guest helper ran");
    assert!(
        runtime
            .query_sandbox(
                "sbx-1",
                Some(&req.idempotency_key),
                Some(&req.template_digest)
            )
            .is_err(),
        "allocation recovery still checks the guest"
    );
    let foreign = runtime
        .query_bound_presence("sbx-1", "another-create", Some(&req.template_digest))
        .unwrap_err();
    assert_eq!(
        foreign.code,
        SandboxErrorCode::IdempotencyConflict,
        "{foreign}"
    );
}
