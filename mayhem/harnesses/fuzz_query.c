/*
 * Fuzzes the SiriDB query language: the same cleri_parse_m() call siridb_query_parse() makes
 * (src/siri/db/query.c) on the compiled siri grammar, then builds the `where` expression of every
 * where-node with cexpr_from_node() (as listener.c enter_where_xxx does) and evaluates it.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <siri/grammar/gramp.h>
#include <siri/grammar/grammar.h>
#include <cexpr/cexpr.h>
#include <cleri/cleri.h>

static cleri_grammar_t * grammar;

int LLVMFuzzerInitialize(int * argc, char *** argv)
{
    (void) argc; (void) argv;
    grammar = compile_siri_grammar_grammar();
    return grammar ? 0 : -1;
}

static int cb(void * obj, cexpr_condition_t * cond)
{
    (void) obj;
    return (int) ((cond->prop ^ (uint32_t) cond->int64) & 1);
}

static void walk(cleri_node_t * node)
{
    if (node == NULL)
        return;
    if (node->cl_obj == NULL)
        return;
    switch (node->cl_obj->gid)
    {
    case CLERI_GID_WHERE_GROUP:
    case CLERI_GID_WHERE_POOL:
    case CLERI_GID_WHERE_SERIES:
    case CLERI_GID_WHERE_SERVER:
    case CLERI_GID_WHERE_SHARD:
    case CLERI_GID_WHERE_TAG:
    case CLERI_GID_WHERE_USER:
        if (node->children && node->children->next)
        {
            cexpr_t * cexpr = cexpr_from_node(node->children->next->node);
            if (cexpr)
            {
                (void) cexpr_run(cexpr, cb, NULL);
                cexpr_free(cexpr);
            }
        }
        break;
    default:
        break;
    }
    for (cleri_children_t * ch = node->children; ch; ch = ch->next)
        walk(ch->node);
}

int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size)
{
    char * q = malloc(size + 1);
    if (q == NULL)
        return 0;
    memcpy(q, data, size);
    q[size] = '\0';
    cleri_parse_t * pr = cleri_parse_m(grammar, q);
    if (pr != NULL)
    {
        if (pr->is_valid)
            walk(pr->tree);
        cleri_parse_free(pr);
    }
    free(q);
    return 0;
}
