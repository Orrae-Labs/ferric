---
title: "Configuration: canary deployments"
description: "Weighted, sticky variant selection for canary rollouts and A/B testing of static content."
---

`canary` assigns each request a variant from a weighted list. The assignment stays stable for a given client. Use it to roll out content gradually or run A/B tests without a reverse proxy.

## `canary`

`canary <name: string> { ... }` assigns a variant from the sticky key and the configured variant weights. Ferric uses one block per request: the first one in the most specific scope that has a `canary` block, such as a `location` before its host. Default: none.

| Sub-directive | Arguments                                                    | Description                                                                                                                                                      | Default |
| ------------- | ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `affinity`    | `ip`, `cookie <name>`, `header <name>`, or `hash <variable>` | Sticky key source. With `cookie` or `header`, Ferric uses the value of the named cookie or header. With `hash`, Ferric uses the value of the named variable. The name itself cannot have variables, and neither can the name of the canary.      | `ip`    |
| `set_cookie`  | `[bool]`                                                     | Set the affinity cookie when the request has none. Valid only with `cookie` affinity.                                                                            | `false` |
| `variant`     | `<value: string> <weight: number>`                           | Declares one variant with its weight. Repeat the directive for more variants. A weight is a whole number from 1 to 4294967295, and only the ratio of the weights matters.                                                       | none    |
| `cookie`      | `{ ... }`                                                    | Configures affinity cookie attributes for `set_cookie`. See [Cookie block](#cookie-block).                                                                       | none    |

```ferric
example.com {
    canary rollout {
        variant stable 90
        variant next 10
    }
}
```

Ferric assigns about 90% of requests to `stable` and 10% to `next`. Each client IP stays on the same variant while the weights do not change.

### Cookie block

The `cookie` block sets the attributes of the affinity cookie that Ferric writes when `set_cookie` is enabled. Without this block, Ferric writes a persistent cookie that survives browser restarts, with `HttpOnly` and `SameSite=Lax`.

> [!note]
> The `cookie` block applies only with `set_cookie` and cookie affinity. It does not change how Ferric reads an existing cookie. With `set_cookie`, the cookie name can only have printable ASCII characters, without spaces, `=`, `;`, and `,`. A name with the prefix `__Secure-` or `__Host-` requires `secure`, and `__Host-` also requires the path `/` and no `domain`, as browsers refuse the cookie otherwise.

| Sub-directive | Arguments         | Description                                                                                                        | Default             |
| ------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------ | ------------------- |
| `ttl`         | `<duration>`      | How long the cookie lasts. Ferric writes it as `Max-Age`.             | `7d` (persistent)   |
| `path`        | `<value: string>` | Cookie path. Printable ASCII, without `;`.                                                                         | `/`                 |
| `domain`      | `<value: string>` | Cookie domain. Omit it or use `""` to scope the cookie to the current host. Write a name that is not ASCII in its `xn--` form. | none (current host) |
| `secure`      | `[bool]`          | Set the `Secure` flag so the cookie is sent only over HTTPS.                                                       | `false`             |
| `httponly`    | `[bool]`          | Set the `HttpOnly` flag so client scripts cannot read the cookie.                                                  | `true`              |
| `samesite`    | `<policy>`        | `SameSite` policy: `strict`, `lax`, or `none`. `none` requires `secure`.                                           | `lax`               |

```ferric
example.com {
    canary rollout {
        affinity cookie ab_variant
        set_cookie
        variant stable 90
        variant next 10
        cookie {
            ttl "30d"
            domain example.com
            secure
            samesite lax
        }
    }
}
```

Ferric writes the `ab_variant` cookie for 30 days, scoped to `example.com`, and sends it only over HTTPS.

## Pipeline position

The canary stage runs after client IP resolution and before the `set_var` and `map` stages. Variants are available for variable interpolation, `map` evaluation, and all downstream stages.

## Variables

Ferric sets these variables during the canary stage:

| Variable         | Description                                         |
| ---------------- | --------------------------------------------------- |
| `canary.variant` | The selected variant name.                          |
| `canary.weight`  | The weight of the selected variant.                 |
| `canary.key`     | The sticky key value Ferric used for the selection. |

### Serve content per variant

```ferric
example.com {
    canary rollout {
        variant stable 90
        variant next 10
    }
    root "/srv/www/{{canary.variant}}"
    index index.html
}
```

Ferric interpolates `canary.variant` per request, so each variant serves its own document root without a reload.

### Branch with `set_var`

```ferric
example.com {
    canary rollout {
        variant stable 90
        variant next 10
    }
    set_var canary.variant r"^next$" is_next {
        value "true"
    }
    #...
}
```

## Client affinity

By default, Ferric hashes the client IP address. A client keeps its variant while the weights do not change. Change the key with `affinity`.

### Cookie

```ferric
example.com {
    canary ab_test {
        affinity cookie ab_variant
        variant control 50
        variant experiment 50
    }
}
```

Ferric hashes the `ab_variant` cookie value. If the cookie is missing, Ferric falls back to the client IP. Use this for A/B tests where the client application sets the cookie.

> [!note]
> Ferric does not set the cookie itself. The client application must set it before the first request. To make Ferric set the cookie, add `set_cookie`.

### Let Ferric set the cookie

```ferric
example.com {
    canary rollout {
        affinity cookie ab_variant
        set_cookie
        variant stable 90
        variant next 10
    }
}
```

When the request has no `ab_variant` cookie, Ferric generates a random sticky key, assigns the variant from the ring, and writes the cookie to the response. By default the cookie is persistent (`ab_variant=<key>; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax`), so the assignment survives browser restarts and IP changes. Use the [Cookie block](#cookie-block) to change the lifetime and other attributes. Use `set_cookie false` to disable. `set_cookie` works only with cookie affinity.

### Header

```ferric
example.com {
    canary rollout {
        affinity header x_canary_group
        variant stable 80
        variant eastus 20
    }
}
```

Ferric hashes the value of the `X-Canary-Group` header. Header names are case-insensitive. If the header is missing, Ferric falls back to the client IP.

### Variable hash

```ferric
example.com {
    canary rollout {
        affinity hash request.cookie.user_id
        variant stable 80
        variant premium 20
    }
}
```

> [!note]
> `hash` affinity runs before the `set_var` and `map` stages, so the variable must be a built-in one such as `request.cookie.<name>`, `request.header.<name>`, or `request.uri.query.<param>`. Every other name is a configuration error. If the request has no such cookie, header, or parameter, Ferric falls back to the client IP.

## Promotion and rollback

The variant weights and the variant list can change on reload. Ferric keeps the assignment for clients whose keys map to an unchanged part of the hash ring. Clients near a variant boundary can move to another variant, which is expected with consistent hashing.

To promote a variant, increase its weight over several reloads. To roll back, decrease the weight or set `variant stable 100`.

For weighted load balancing across backend servers, see [HTTP reverse proxy](/docs/configuration/proxy/reverse-proxy).

## Observability

### Trace spans

The canary stage sets these attributes on its `ferric.stage.canary` span:

| Attribute                  | Type   | Description                                                                                                                |
| -------------------------- | ------ | -------------------------------------------------------------------------------------------------------------------------- |
| `ferric.canary.variant`    | string | The selected variant name.                                                                                                 |
| `ferric.canary.name`       | string | The canary block name.                                                                                                     |
| `ferric.canary.key_source` | string | Where the key came from: `ip`, `cookie`, `header`, `hash`, or `generated` (a random key persisted in the affinity cookie). |
| `ferric.canary.weight`     | int    | The weight of the selected variant.                                                                                        |

### Metrics

| Metric                   | Type    | Description                                                                                                                                |
| ------------------------ | ------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `ferric.canary.requests` | Counter | Total requests processed by canary blocks. The attributes `ferric.canary.name` and `ferric.canary.variant` distinguish series per variant. |

### Access log fields

Ferric writes the selected variant to the custom access log field `ferric.canary.variant`. See [Logging](../observability/logging.md) for how to enable custom fields.

## See also

- [HTTP map](/docs/configuration/routing/map)
- [Conditionals and variables](/docs/configuration/fundamentals/conditionals)
- [Static file serving](/docs/configuration/content/static-files)
