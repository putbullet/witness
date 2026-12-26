package com.witness.backend.reporting.service;

import com.witness.backend.reporting.dto.StatisticsResponse;
import com.witness.backend.reporting.repository.StatisticsRepository;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

/** Provides the reporting operations used by the statistics API. */
@Service
@Profile("!init")
public class StatisticsService {
    private final StatisticsRepository statistics;

    public StatisticsService(StatisticsRepository statistics) {
        this.statistics = statistics;
    }

    public StatisticsResponse getStatistics() {
        return statistics.getStatistics();
    }
}
