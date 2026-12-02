from engine.policy import Policy, Rule
from engine.validate import validate_resource


def test_missing_label_is_reported():
    policy = Policy(name="p", rules=[Rule(name="team-label", kind="Pod", require_labels=["team"])])
    assert validate_resource({"kind": "Pod", "metadata": {"labels": {}}}, policy) == [
        "team-label: missing label 'team'"
    ]


def test_privileged_container_is_rejected():
    policy = Policy(name="p", rules=[Rule(name="no-priv", kind="Pod", deny_privileged=True)])
    pod = {
        "kind": "Pod",
        "metadata": {"name": "bad"},
        "spec": {"containers": [{"name": "shell", "securityContext": {"privileged": True}}]},
    }
    assert validate_resource(pod, policy) == ["no-priv: container 'shell' must not be privileged"]


def test_multiple_violations_are_collected_without_raising():
    policy = Policy(
        name="strict",
        rules=[
            Rule(
                name="prod",
                kind="Pod",
                require_labels=["team"],
                deny_privileged=True,
                allowed_registries=["ghcr.io/vijayabaskarr-06/"],
                require_resource_limits=True,
                blocked_namespaces=["kube-system"],
            )
        ],
    )
    pod = {
        "kind": "Pod",
        "metadata": {"namespace": "kube-system", "labels": {}},
        "spec": {
            "containers": [
                {"name": "app", "image": "docker.io/ubuntu:latest", "securityContext": {"privileged": True}}
            ]
        },
    }
    violations = validate_resource(pod, policy)
    assert len(violations) == 5


def test_privileged_init_container_is_rejected():
    policy = Policy(name="p", rules=[Rule(name="no-priv", kind="Pod", deny_privileged=True)])
    pod = {
        "kind": "Pod",
        "spec": {
            "initContainers": [{"name": "db-bootstrap", "securityContext": {"privileged": True}}],
            "containers": [{"name": "api", "securityContext": {"privileged": False}}],
        },
    }
    assert validate_resource(pod, policy) == ["no-priv: init container 'db-bootstrap' must not be privileged"]


def test_privileged_init_and_app_containers_are_both_reported():
    policy = Policy(name="p", rules=[Rule(name="no-priv", kind="Pod", deny_privileged=True)])
    pod = {
        "kind": "Pod",
        "spec": {
            "initContainers": [{"name": "init", "securityContext": {"privileged": True}}],
            "containers": [{"name": "shell", "securityContext": {"privileged": True}}],
        },
    }
    assert validate_resource(pod, policy) == [
        "no-priv: init container 'init' must not be privileged",
        "no-priv: container 'shell' must not be privileged",
    ]


def test_privileged_check_never_raises_on_missing_or_odd_fields():
    policy = Policy(name="p", rules=[Rule(name="no-priv", kind="Pod", deny_privileged=True)])
    for spec in (
        None,
        {},
        {"initContainers": None, "containers": None},
        {"initContainers": [{"name": "init", "securityContext": None}]},
        {"initContainers": [{"name": "init"}], "containers": [{"name": "app", "securityContext": "odd"}]},
        {"initContainers": ["not-a-dict", None]},
    ):
        assert validate_resource({"kind": "Pod", "spec": spec}, policy) == []


def test_privileged_init_example_is_rejected():
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parents[1]
    pod = yaml.safe_load((root / "examples" / "pod-privileged-init.yaml").read_text(encoding="utf-8"))
    policy = Policy(name="p", rules=[Rule(name="no-priv", kind="Pod", deny_privileged=True)])
    assert validate_resource(pod, policy) == ["no-priv: init container 'db-bootstrap' must not be privileged"]
