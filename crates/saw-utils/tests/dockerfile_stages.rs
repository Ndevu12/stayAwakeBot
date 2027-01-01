//! Dockerfile stages, variables, users, transfers and run flags read into the parts later readers
//! ask about.

use saw_utils::dockerfile::{Arguments, Form, ImageReference, Instruction, VariableSource, expand_word, is_dockerfile_name, read_dockerfile, variable_references};

fn arguments<'d>(instruction: &'d Instruction) -> &'d Arguments {
    &instruction.arguments
}

#[test]
fn from_reads_its_platform_tag_digest_and_stage_name() {
    let read = read_dockerfile("FROM --platform=$BUILDPLATFORM golang:1.22 AS Build\nFROM registry:5000/team/app@sha256:abc\nFROM scratch\n");
    let stage = &read.stages[0];
    assert_eq!((stage.name.as_deref(), stage.platform.as_deref()), (Some("build"), Some("$BUILDPLATFORM")));
    assert_eq!(stage.image, ImageReference { name: "golang".into(), tag: Some("1.22".into()), digest: None });
    assert_eq!(read.stages[1].image, ImageReference { name: "registry:5000/team/app".into(), tag: None, digest: Some("sha256:abc".into()) });
    assert!(read.stages[2].image.is_scratch());
    assert_eq!(read.final_stage().map(|stage| stage.index), Some(2));
}

#[test]
fn each_instruction_knows_its_stage_and_each_stage_its_base() {
    let read = read_dockerfile("ARG BASE=alpine\nFROM $BASE AS build\nUSER builder\nRUN make\nFROM build AS test\nRUN make test\nFROM alpine\n");
    let stages: Vec<Option<usize>> = read.instructions.iter().map(|instruction| instruction.stage).collect();
    assert_eq!(stages, [None, Some(0), Some(0), Some(0), Some(1), Some(1), Some(2)]);
    assert_eq!(read.stages[0].image_as_written, "$BASE");
    assert_eq!(read.stages[0].image.name, "alpine");
    assert_eq!(read.stages[1].base_stage, Some(0));
    assert_eq!(read.stage_instructions(&read.stages[1]).len(), 2);
    assert_eq!(read.user_in_effect(&read.stages[1]).map(|user| user.instruction.line), Some(3));
    assert!(read.user_in_effect(&read.stages[2]).is_none());
    assert_eq!(read.stage_named("BUILD").map(|stage| stage.index), Some(0));
}

#[test]
fn arg_before_from_is_global_and_reaches_a_stage_only_when_declared_again() {
    let read = read_dockerfile("ARG VERSION=1.2\nARG TOKEN\nFROM app:${VERSION}\nRUN echo\nARG VERSION\nRUN echo\n");
    assert_eq!(read.stages[0].image.tag.as_deref(), Some("1.2"));
    assert_eq!(read.global_variables().value("VERSION"), Some("1.2"));
    assert_eq!(read.global_variables().get("TOKEN").map(|token| token.value.clone()), Some(None));
    assert_eq!(read.variables_before(3).value("VERSION"), None);
    assert_eq!(read.variables_before(5).value("VERSION"), Some("1.2"));
    assert_eq!(read.stages[0].image_read.referenced, ["VERSION"]);
}

#[test]
fn env_reads_several_pairs_quoted_values_and_the_legacy_form() {
    let read = read_dockerfile("FROM alpine\nENV A=1 B=\"two words\" C=${SECRET}\nENV LEGACY some value\nLABEL org.opencontainers.image.title=\"app\"\n");
    let Arguments::Pairs(pairs) = arguments(&read.instructions[1]) else { panic!("ENV reads as pairs") };
    let written: Vec<(&str, &str)> = pairs.iter().map(|pair| (pair.key.as_str(), pair.raw_value.as_str())).collect();
    assert_eq!(written, [("A", "1"), ("B", "\"two words\""), ("C", "${SECRET}")]);
    assert_eq!(pairs[2].references, ["SECRET"]);
    let Arguments::Pairs(legacy) = arguments(&read.instructions[2]) else { panic!("legacy ENV reads as pairs") };
    assert_eq!((legacy[0].key.as_str(), legacy[0].raw_value.as_str()), ("LEGACY", "some value"));
    assert_eq!(read.variables_before(3).value("B"), Some("two words"));
    let Arguments::Pairs(label) = arguments(&read.instructions[3]) else { panic!("LABEL reads as pairs") };
    assert_eq!(label[0].key, "org.opencontainers.image.title");
}

#[test]
fn arg_declarations_keep_their_defaults_and_the_last_value_set_wins() {
    let read = read_dockerfile("FROM alpine\nARG DB_PASSWORD API_KEY=${DB_PASSWORD}-x\nENV DB_PASSWORD=${DB_PASSWORD}\nARG DB_PASSWORD=other\nRUN true\n");
    let Arguments::Declarations(declarations) = arguments(&read.instructions[1]) else { panic!("ARG reads as declarations") };
    assert_eq!((declarations[0].name.as_str(), declarations[0].raw_default.as_deref()), ("DB_PASSWORD", None));
    assert_eq!((declarations[1].raw_default.as_deref(), declarations[1].references.as_slice()), (Some("${DB_PASSWORD}-x"), &["DB_PASSWORD".to_string()][..]));
    let before_second_arg = read.variables_before(3);
    assert_eq!(before_second_arg.get("DB_PASSWORD").map(|variable| variable.source), Some(VariableSource::Env));
    assert_eq!(before_second_arg.value("DB_PASSWORD"), Some(""));
    let scope = read.variables_before(4);
    assert_eq!(scope.get("DB_PASSWORD").map(|variable| (variable.source, variable.value.as_deref())), Some((VariableSource::Arg, Some("other"))));
    assert_eq!(scope.value("API_KEY"), Some("-x"));
}

#[test]
fn a_stage_built_on_another_inherits_its_args_and_env() {
    let read = read_dockerfile("FROM alpine AS base\nARG ONLY_ARG=a\nENV HOME_DIR=/srv\nFROM base\nUSER ${HOME_DIR:+app}:${GROUP:-staff}\n");
    let user = read.expand_at(4, &read.instructions[4].raw_arguments);
    assert_eq!(user.text, "app:staff");
    assert!(user.unresolved.is_empty());
    assert_eq!(read.variables_before(4).value("ONLY_ARG"), Some("a"));
    let Arguments::User(written) = arguments(&read.instructions[4]) else { panic!("USER reads as a user") };
    assert_eq!((written.user.as_str(), written.group.as_deref()), ("${HOME_DIR:+app}", Some("${GROUP:-staff}")));
}

#[test]
fn copy_and_add_read_their_sources_destination_and_flags() {
    let read = read_dockerfile("FROM alpine\nCOPY --from=build --chown=app:app --chmod=0755 /out/a /out/b /usr/bin/\nADD --link [\"a b.tgz\", \"/opt/\"]\n");
    let Arguments::Transfer(copy) = arguments(&read.instructions[1]) else { panic!("COPY reads as a transfer") };
    assert_eq!((copy.sources.as_slice(), copy.destination.as_deref()), (&["/out/a".to_string(), "/out/b".to_string()][..], Some("/usr/bin/")));
    assert_eq!((copy.from.as_deref(), copy.chown.as_deref(), copy.chmod.as_deref()), (Some("build"), Some("app:app"), Some("0755")));
    let Arguments::Transfer(add) = arguments(&read.instructions[2]) else { panic!("ADD reads as a transfer") };
    assert!(add.exec_form);
    assert_eq!(add.sources, ["a b.tgz"]);
    assert!(read.instructions[2].flag("link").is_some_and(|flag| flag.value.is_none()));
}

#[test]
fn run_reads_its_mounts_and_other_flags() {
    let read = read_dockerfile("FROM alpine\nRUN --mount=type=secret,id=npm,target=/root/.npmrc --mount=\"type=cache,target=/var/cache\" --network=none --security=insecure npm ci\n");
    let run = &read.instructions[1];
    let Arguments::Run(arguments) = arguments(run) else { panic!("RUN reads as a run") };
    assert_eq!(arguments.form, Form::Shell("npm ci".into()));
    let kinds: Vec<&str> = arguments.mounts.iter().map(|mount| mount.kind.as_str()).collect();
    assert_eq!(kinds, ["secret", "cache"]);
    assert_eq!(arguments.mounts[0].option("id"), Some("npm"));
    assert_eq!((run.flag_value("network"), run.flag_value("security")), (Some("none"), Some("insecure")));
    assert_eq!(run.flags_named("mount").count(), 2);
}

#[test]
fn words_expand_with_defaults_alternatives_quotes_and_escapes() {
    let lookup = |name: &str| (name == "SET").then_some("v").or_else(|| (name == "EMPTY").then_some(""));
    let read = |text: &str| expand_word(text, '\\', &lookup);
    assert_eq!(read("${SET:-d}/${EMPTY:-d}/${EMPTY-d}/${NONE-d}").text, "v/d//d");
    assert_eq!(read("${SET:+alt}|${NONE:+alt}|$SET|'$SET'|\"$SET\"|\\$SET").text, "alt||v|$SET|v|$SET");
    assert_eq!(read("${SET#v}").inexact, ["SET"]);
    assert_eq!(read("${NONE:?missing}").inexact, ["NONE"]);
    assert_eq!(read("${SET").inexact, ["SET"]);
    assert_eq!(variable_references("$A ${B:-$C} $$ $1 cost$", '\\'), ["A", "B", "C", "$", "1"]);
    assert_eq!(expand_word("`$SET", '`', &lookup).text, "$SET");
}

#[test]
fn onbuild_reads_the_instruction_it_defers() {
    let read = read_dockerfile("FROM alpine\nONBUILD RUN <<EOF\necho later\nEOF\n");
    let Arguments::OnBuild(deferred) = arguments(&read.instructions[1]) else { panic!("ONBUILD reads its instruction") };
    assert_eq!(deferred.keyword, "RUN");
    assert_eq!(read.instructions[1].heredocs[0].body, "echo later\n");
}

#[test]
fn dockerfile_and_containerfile_names_are_recognised() {
    for name in ["Dockerfile", "dockerfile", "Containerfile", "Dockerfile.prod", "api.Dockerfile", "web.containerfile"] {
        assert!(is_dockerfile_name(name), "{name}");
    }
    for name in ["Dockerfiles", "my-dockerfile", ".dockerfile", "dockerfile.md.txt.bak-not", "docker-compose.yml"] {
        assert_eq!(is_dockerfile_name(name), name == "dockerfile.md.txt.bak-not", "{name}");
    }
}

#[test]
fn a_realistic_multi_stage_file_reads_whole() {
    let text = "# syntax=docker/dockerfile:1.7\n\
ARG NODE_VERSION=20\n\
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS deps\n\
WORKDIR /app\n\
COPY package.json package-lock.json ./\n\
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc \\\n    npm ci --omit=dev\n\
\n\
FROM deps AS build\n\
ARG NODE_VERSION\n\
ENV NODE_ENV=production \\\n    APP_VERSION=${NODE_VERSION}\n\
COPY . .\n\
RUN npm run build\n\
\n\
FROM gcr.io/distroless/nodejs20-debian12@sha256:0123 AS runtime\n\
COPY --from=build --chown=1000:1000 /app/dist /srv\n\
USER 1000\n\
EXPOSE 8080/tcp\n\
HEALTHCHECK --interval=30s CMD [\"/nodejs/bin/node\", \"/srv/health.js\"]\n\
ENTRYPOINT [\"/nodejs/bin/node\", \"/srv/index.js\"]\n";
    let read = read_dockerfile(text);
    assert!(read.notes.is_empty(), "{:?}", read.notes);
    let names: Vec<Option<&str>> = read.stages.iter().map(|stage| stage.name.as_deref()).collect();
    assert_eq!(names, [Some("deps"), Some("build"), Some("runtime")]);
    assert_eq!(read.stages[0].image, ImageReference { name: "node".into(), tag: Some("20-alpine".into()), digest: None });
    assert_eq!(read.stages[1].base_stage, Some(0));
    let env_line = read.instructions.iter().position(|instruction| instruction.is("ENV")).unwrap_or_default();
    assert_eq!(read.variables_before(env_line + 1).value("APP_VERSION"), Some("20"));
    let runtime = read.final_stage().expect("a final stage");
    assert_eq!(read.user_in_effect(runtime).map(|user| user.instruction.raw_arguments.as_str()), Some("1000"));
    assert_eq!(read.stage_instructions(runtime).len(), 6);
    assert_eq!(read.instructions.last().map(|instruction| instruction.line), Some(21));
}
