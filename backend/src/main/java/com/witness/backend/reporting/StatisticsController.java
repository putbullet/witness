package com.witness.backend.reporting;

import com.witness.backend.reporting.dto.StatisticsResponse;
import com.witness.backend.reporting.service.StatisticsService;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("!init")
class StatisticsController {
    private final StatisticsService statistics;

    StatisticsController(StatisticsService statistics) {
        this.statistics = statistics;
    }

    @GetMapping("/api/admin/statistics")
    StatisticsResponse statistics() {
        return statistics.getStatistics();
    }
}
