// Spring Cloud Gateway Server WebFlux integration example for enrolled routes.
package example.wardlattice;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Set;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.route.Route;
import org.springframework.cloud.gateway.support.ServerWebExchangeUtils;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

public final class WardlatticeObservationFilter implements GlobalFilter {
    public record Signal(String source_id, String kind, String evidence_digest, String observed_at) {}
    @FunctionalInterface
    public interface ObservationSink {
        void offer(Map<String, Object> observation);
    }

    private final Set<String> routes;
    private final ObservationSink sink;

    public WardlatticeObservationFilter(Set<String> routes, ObservationSink sink) {
        this.routes = Set.copyOf(routes);
        this.sink = sink;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        Route route = exchange.getAttribute(ServerWebExchangeUtils.GATEWAY_ROUTE_ATTR);
        if (route == null || !routes.contains(route.getId())) {
            return chain.filter(exchange);
        }
        String observedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
        return chain.filter(exchange).doFinally(ignored -> {
            // Only a trusted in-process policy component populates this typed value.
            Signal[] signals = exchange.getAttribute("wardlattice.ai.signals");
            try {
                sink.offer(Map.of(
                    "observed_at", observedAt,
                    "route_id", route.getId(),
                    "request_id", exchange.getRequest().getId(),
                    "signals", signals == null ? new Signal[0] : signals.clone()
                ));
            } catch (RuntimeException ignoredSinkFailure) {
                // The non-blocking sink owns failure and loss metrics.
            }
        });
    }
}
