// SPDX-License-Identifier: Apache-2.0
#include "codex_policy.h"
#include "remote.h"
#include <stdio.h>
#include <string.h>

static const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.";

bool cx_workspace(const char *path)
{
    // Only a dedicated subdirectory, never a home, filesystem root, hidden
    // directory, or glob. The host must provision it without private data.
    if (!path || path[0]!='/' || strlen(path)>REMOTE_TEXT) return false;
    unsigned depth=0;
    for (const char *s=path+1;;++s) {
        size_t n=strspn(s,alphabet);
        if (!n || *s=='.') return false;
        ++depth;
        s+=n;
        if (!*s) break;
        if (*s!='/') return false;
    }
    return depth>=2 && (depth>2 || (strncmp(path,"/Users/",7) && strncmp(path,"/home/",6)));
}

static bool identifier(const char *s,bool model)
{
    if (!s || !*s || strlen(s)>128) return false;
    for (;*s;++s) if (!strchr(alphabet,*s) && !(model && (*s=='/' || *s==':'))) return false;
    return true;
}

int cx_thread_params(char *out,size_t capacity,const char *workspace,const char *model,const char *profile)
{
    if (!cx_workspace(workspace) || !identifier(model,true) || !profile || strncmp(profile,"mosaico-",8) ||
        strlen(profile)!=40 || strspn(profile+8,"0123456789abcdef")!=32) return -1;
    // Plain `sandbox:read-only` also allows reads outside the chosen root.
    // Supply a fresh named profile instead and require its provenance back.
    int n=snprintf(out,capacity,
        "{\"model\":\"%s\",\"modelProvider\":\"openai\",\"allowProviderModelFallback\":false,"
        "\"ephemeral\":true,\"approvalPolicy\":\"never\",\"approvalsReviewer\":\"user\","
        "\"cwd\":\"%s\",\"environments\":[],\"runtimeWorkspaceRoots\":[],\"permissions\":\"%s\","
        "\"config\":{\"default_permissions\":\"%s\",\"permissions\":{\"%s\":{\"filesystem\":{\"%s\":\"read\"},"
        "\"network\":{\"enabled\":false}}},\"web_search\":\"disabled\",\"project_doc_max_bytes\":0,"
        "\"shell_environment_policy\":{\"inherit\":\"none\"},"
        "\"features\":{\"apps\":false,\"multi_agent\":false,\"plugins\":false,\"hooks\":false,\"shell_tool\":false}}}",
        model,workspace,profile,profile,profile,workspace);
    return n>=0 && (size_t)n<capacity ? n : -1;
}

static bool eq(const json_t *v,const char *s)
{
    return string(v) && !strcmp(string(v),s);
}

static bool absent(const json_t *v) { return !v || is(v,'n'); }

bool cx_thread_valid(const json_t *r,const char *workspace,const char *model,const char *profile)
{
    const json_t *thread=field(r,"thread"), *sandbox=field(r,"sandbox"), *active=field(r,"activePermissionProfile");
    const json_t *roots=field(r,"runtimeWorkspaceRoots"), *sources=field(r,"instructionSources");
    return eq(field(r,"modelProvider"),"openai") && eq(field(r,"model"),model) && absent(field(r,"serviceTier")) &&
        eq(field(r,"approvalPolicy"),"never") && eq(field(r,"cwd"),workspace) &&
        is(roots,'[') && roots->width==1 && is(sources,'[') && sources->width==1 &&
        is(field(thread,"canAcceptDirectInput"),'t') && eq(field(field(thread,"status"),"type"),"idle") &&
        is(field(thread,"turns"),'[') && field(thread,"turns")->width==1 &&
        eq(field(active,"id"),profile) && absent(field(active,"extends")) &&
        eq(field(sandbox,"type"),"readOnly") && is(field(sandbox,"networkAccess"),'f') &&
        is(field(thread,"ephemeral"),'t') && eq(field(thread,"cwd"),workspace) &&
        eq(field(thread,"model"),model) && eq(field(thread,"modelProvider"),"openai") &&
        eq(field(thread,"cliVersion"),"0.153.4") && identifier(string(field(thread,"id")),false);
}

int cx_turn_params(char *out,size_t capacity,const char *workspace,const char *model,const char *thread,const char *text)
{
    if (!cx_workspace(workspace) || !identifier(model,true) || !identifier(thread,false) ||
        !text || !text[strspn(text," ")] || strlen(text)>REMOTE_TEXT) return -1;
    char quoted[2*REMOTE_TEXT+1];
    size_t used=0;
    for (;*text;++text) {
        if (*text<' ' || *text>'~') { remote_clear(quoted,sizeof(quoted)); return -1; }
        if (*text=='\\' || *text=='"') quoted[used++]='\\';
        quoted[used++]=*text;
    }
    quoted[used]=0;
    // Inherit the verified sticky profile. An explicit legacy sandboxPolicy
    // on the turn would replace its restricted filesystem rules.
    int n=snprintf(out,capacity,"{\"threadId\":\"%s\",\"model\":\"%s\",\"approvalPolicy\":\"never\","
        "\"environments\":[],\"input\":[{\"type\":\"text\",\"text\":\"%s\"}]}",thread,model,quoted);
    remote_clear(quoted,sizeof(quoted));
    return n>=0 && (size_t)n<capacity ? n : -1;
}
