<?php

declare(strict_types=1);

namespace Olgun\SecurityCheck\Checks\Config;

use Olgun\SecurityCheck\BaseCheck;
use Olgun\SecurityCheck\Context;
use Olgun\SecurityCheck\Severity;

/** GraphQL endpoints without max query depth/complexity limits or with introspection/GraphiQL enabled in production risk DoS and schema exposure. */
final class GraphqlSecurity extends BaseCheck
{
    public function group(): string { return 'config'; }

    public function applies(Context $context): bool
    {
        return $context->files->exists('config/lighthouse.php')
            || $context->files->exists('config/graphql.php')
            || is_array($context->config('lighthouse'))
            || is_array($context->config('graphql'))
            || in_array('nuwave/lighthouse', $context->requiredPackages(), true)
            || in_array('rebing/graphql-laravel', $context->requiredPackages(), true);
    }

    public function appliesToDiff(array $changedFiles): bool
    {
        return self::anyPathPrefix($changedFiles, ['config/lighthouse.php', 'config/graphql.php', 'composer.json']);
    }

    public function run(Context $context): array
    {
        $out = [];

        $lighthouse = $context->config('lighthouse');
        if (is_array($lighthouse)) {
            $sec = (array) ($lighthouse['security'] ?? []);
            $depth = (int) ($sec['max_query_depth'] ?? 0);
            $complexity = (int) ($sec['max_query_complexity'] ?? 0);
            $disableIntrospection = $sec['disable_introspection'] ?? 0;

            if ($depth <= 0) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Lighthouse GraphQL security.max_query_depth is disabled (0): deeply nested cyclic queries can exhaust server CPU and memory.',
                    'Set lighthouse.security.max_query_depth to a bounded integer (for example 10–15) in config/lighthouse.php.',
                    'config/lighthouse.php',
                );
            }
            if ($complexity <= 0) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'Lighthouse GraphQL security.max_query_complexity is disabled (0): attackers can batch expensive resolvers in one request.',
                    'Set lighthouse.security.max_query_complexity to a bounded integer (for example 100–300) in config/lighthouse.php.',
                    'config/lighthouse.php',
                );
            }
            if (($context->production() || $context->strict) && ($disableIntrospection === 0 || $disableIntrospection === false)) {
                $out[] = $this->finding(
                    $context->production() ? Severity::Medium : Severity::Low,
                    'Lighthouse GraphQL introspection is enabled: attackers can enumerate every type, field, and mutation in the schema.',
                    'Set lighthouse.security.disable_introspection to DisableIntrospection::ENABLED in production.',
                    'config/lighthouse.php',
                );
            }
        }

        $graphql = $context->config('graphql');
        if (is_array($graphql)) {
            $sec = (array) ($graphql['security'] ?? []);
            if (array_key_exists('query_max_depth', $sec) && ($sec['query_max_depth'] === null || (int) $sec['query_max_depth'] <= 0)) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'GraphQL security.query_max_depth is disabled: deeply nested queries can trigger denial of service.',
                    'Set graphql.security.query_max_depth to a bounded limit (for example 10–15) in config/graphql.php.',
                    'config/graphql.php',
                );
            }
            if (array_key_exists('query_max_complexity', $sec) && ($sec['query_max_complexity'] === null || (int) $sec['query_max_complexity'] <= 0)) {
                $out[] = $this->finding(
                    Severity::Medium,
                    'GraphQL security.query_max_complexity is disabled: complex batched queries can overload resolvers.',
                    'Set graphql.security.query_max_complexity to a bounded limit in config/graphql.php.',
                    'config/graphql.php',
                );
            }
            if ($context->production() && (($graphql['graphiql']['display'] ?? false) === true)) {
                $out[] = $this->finding(
                    Severity::High,
                    'GraphiQL interactive IDE is enabled in production (graphql.graphiql.display = true).',
                    'Disable GraphiQL in production by binding display to env(\'APP_DEBUG\', false) or false.',
                    'config/graphql.php',
                );
            }
            if (($context->production() || $context->strict) && (($sec['disable_introspection'] ?? false) === false)) {
                $out[] = $this->finding(
                    $context->production() ? Severity::Medium : Severity::Low,
                    'GraphQL introspection is enabled in config/graphql.php.',
                    'Set graphql.security.disable_introspection to true in production.',
                    'config/graphql.php',
                );
            }
        }

        return $out;
    }
}
