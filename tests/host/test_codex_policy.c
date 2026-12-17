// SPDX-License-Identifier: Apache-2.0
#include "codex_policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define ROOT "/lab/mosaico"
#define PROFILE "mosaico-0123456789abcdef0123456789abcdef"
#define MODEL "fixture-v1"
static char line[3072];
static json_t tokens[512];

static const json_t *parse(void)
{
    assert(json_parse_line(line,tokens,512));
    return tokens;
}

static bool accepts(const char *profile,const char *roots,const char *policy,const char *extra)
{
    snprintf(line,sizeof(line),"{\"model\":\"" MODEL "\",\"modelProvider\":\"openai\",\"approvalPolicy\":\"never\","
        "\"thread\":{\"id\":\"t1\",\"cwd\":\"" ROOT "\",\"modelProvider\":\"openai\",\"model\":\"" MODEL "\","
        "\"ephemeral\":true,\"cliVersion\":\"0.153.4\",\"status\":{\"type\":\"idle\"},\"turns\":[],"
        "\"canAcceptDirectInput\":true},\"cwd\":\"" ROOT "\",\"instructionSources\":[],"
        "\"runtimeWorkspaceRoots\":%s,\"activePermissionProfile\":%s,\"sandbox\":%s%s}",roots,profile,policy,extra);
    return cx_thread_valid(parse(),ROOT,MODEL,PROFILE);
}

int main(void)
{
    const char *bad[]={"/", "/Users/test", "/home/test", "/var", "/Users", "relative/path", "/lab/../root",
        "/lab/./safe", "/lab//safe", "/lab/safe/", "/lab/\"dir", "/lab/.ssh", "/lab/{dir}", "/lab/bin*"};
    for (size_t i=0;i<sizeof(bad)/sizeof(*bad);++i) assert(!cx_workspace(bad[i]));
    assert(cx_workspace("/Users/test/Projects/isolated") && cx_workspace(ROOT));
    assert(cx_thread_params(line,32,ROOT,MODEL,PROFILE)<0);
    assert(cx_thread_params(line,sizeof(line),ROOT,"x\",\"model\":\"y",PROFILE)<0);
    assert(cx_thread_params(line,sizeof(line),ROOT,MODEL,"default")<0);
    assert(cx_thread_params(line,sizeof(line),ROOT,MODEL,PROFILE)>0);
    const json_t *r=parse(), *config=field(r,"config"), *profile=field(field(config,"permissions"),PROFILE);
    assert(is(field(r,"allowProviderModelFallback"),'f') && is(field(r,"ephemeral"),'t'));
    assert(!strcmp(string(field(r,"permissions")),PROFILE) && !field(r,"sandbox"));
    // The app server reloads config for the thread-scoped MCP inventory.
    assert(!strcmp(string(field(config,"default_permissions")),PROFILE));
    assert(!strcmp(string(field(r,"approvalPolicy")),"never"));
    assert(!strcmp(string(field(field(profile,"filesystem"),ROOT)),"read"));
    assert(is(field(r,"environments"),'[') && field(r,"environments")->width==1);
    assert(!field(field(profile,"filesystem"),":root") && is(field(field(profile,"network"),"enabled"),'f'));
    assert(!strcmp(string(field(config,"web_search")),"disabled"));
    assert(is(field(field(config,"features"),"apps"),'f'));
    const char *active="{\"id\":\"" PROFILE "\"}", *roots="[]";
    const char *sandbox="{\"type\":\"readOnly\",\"networkAccess\":false}";
    assert(accepts(active,roots,sandbox,""));
    assert(!accepts(active,roots,sandbox,",\"serviceTier\":\"priority\""));
    assert(!accepts("{\"id\":\":read-only\"}",roots,sandbox,""));
    assert(!accepts("{\"id\":\"" PROFILE "\",\"extends\":\":workspace\"}",roots,sandbox,""));
    assert(!accepts(active,"[\"" ROOT "\"]",sandbox,""));
    assert(!accepts(active,"[\"" ROOT "\",\"/etc\"]",sandbox,""));
    assert(!accepts(active,roots,"{\"type\":\"readOnly\",\"networkAccess\":true}",""));
    assert(!accepts(active,roots,"{\"type\":\"workspaceWrite\",\"networkAccess\":false}",""));
    assert(cx_turn_params(line,sizeof(line),ROOT,MODEL,"t1","One \"message\" \\ only")>0);
    r=parse();
    assert(!field(r,"sandboxPolicy") && !field(r,"permissions"));
    assert(is(field(r,"environments"),'[') && field(r,"environments")->width==1);
    assert(!strcmp(string(field(r,"threadId")),"t1") && !strcmp(string(field(r,"model")),MODEL));
    assert(!strcmp(string(field(field(r,"input")+1,"text")),"One \"message\" \\ only"));
    assert(cx_turn_params(line,sizeof(line),ROOT,MODEL,"t1","Hi\nthere")<0);
    assert(cx_turn_params(line,sizeof(line),ROOT,MODEL,"t\"2","Prompt")<0);
    puts("Codex: restricted thread, exact roots, no fallback or implicit permission downgrade");
}
