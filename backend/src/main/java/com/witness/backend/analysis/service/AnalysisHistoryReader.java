package com.witness.backend.analysis.service;

import com.witness.backend.analysis.dto.AdminAnalysisHistoryResponse;
import com.witness.backend.analysis.dto.AnalysisHistoryResponse;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.capture.CaptureLookup;
import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AnalysisHistoryReader {
    public static final int PAGE_SIZE = 25;
    public static final int MAX_PAGE = Integer.MAX_VALUE / PAGE_SIZE;

    private final AnalysisRepository analyses;
    private final CaptureLookup captures;
    private final AccountStatusChecker accounts;

    public AnalysisHistoryReader(AnalysisRepository analyses, CaptureLookup captures, AccountStatusChecker accounts) {
        this.analyses = analyses;
        this.captures = captures;
        this.accounts = accounts;
    }

    @Transactional(readOnly = true)
    public AnalysisHistoryResponse list(int page, String term, AuthenticatedUser user) {
        if (user == null || !accounts.isActive(user.getId())) {
            throw new AccessDeniedException("An active account is required.");
        }
        var ownerId = user.getId();
        var window = PageRequest.of(page, PAGE_SIZE);
        var slice = term.isEmpty()
                ? analyses.findAllByRequestedByOrderByCreatedAtDescIdDesc(ownerId, window)
                : analyses.searchHistory(ownerId, term, window);
        var captureIds = slice.stream().map(Analysis::getCaptureId).distinct().toList();
        var captureNames = captures.findNamesForOwner(ownerId, captureIds);
        var entries = slice.stream()
                .map(analysis -> new AnalysisHistoryResponse.Entry(
                        analysis.getId(), analysis.getCaptureId(), captureNames.get(analysis.getCaptureId()),
                        analysis.getCreatedAt(), analysis.getStatus()))
                .toList();
        return new AnalysisHistoryResponse(page, slice.hasNext(), entries);
    }

    @Transactional(readOnly = true)
    public AdminAnalysisHistoryResponse listForAdmin(int page, AuthenticatedUser user) {
        if (user == null || user.getAuthorities().stream().noneMatch(role -> "ROLE_ADMIN".equals(role.getAuthority()))
                || !accounts.isActive(user.getId())) {
            throw new AccessDeniedException("An active administrator account is required.");
        }
        var slice = analyses.findAllByOrderByCreatedAtDescIdDesc(PageRequest.of(page, PAGE_SIZE));
        return new AdminAnalysisHistoryResponse(page, slice.hasNext(), slice.getContent());
    }
}
