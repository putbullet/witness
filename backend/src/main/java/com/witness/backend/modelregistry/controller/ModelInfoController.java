package com.witness.backend.modelregistry.controller;

import com.witness.backend.modelregistry.dto.ModelInfoResponse;
import com.witness.backend.modelregistry.service.ModelInfoService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Exposes active model metadata and runtime consistency details for administrators. */
@RestController
@RequestMapping("/api/admin/models")
public class ModelInfoController {

    private final ModelInfoService service;

    public ModelInfoController(ModelInfoService service) {
        this.service = service;
    }

    @GetMapping("/current")
    public ModelInfoResponse getCurrentModelInfo() {
        return service.getCurrentModelInfo();
    }
}
