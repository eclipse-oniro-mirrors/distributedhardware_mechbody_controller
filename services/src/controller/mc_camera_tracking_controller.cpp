/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <cmath>
#include <memory>
#include <valarray>
#include <atomic>
#include "load_mechbody_adapter.h"
#include "mc_camera_tracking_controller.h"
#include "mechbody_controller_service.h"
#include "mc_controller_ipc_death_listener.h"
#include "os_account_manager.h"
#include "capture_scene_const.h"
#include "mechbody_controller_utils.h"
#include "hisysevent_utils.h"
#include "notification_utils.h"
#include "parameters.h"

namespace OHOS {
namespace MechBodyController {
namespace {
    const std::string TAG = "McCameraTrackingController";

    constexpr float DOUBLE = 2.0f;
    constexpr int32_t NUM_1 = 1;
    constexpr int32_t NUM_2 = 2;

    constexpr int VALID_INCLINATION_ANGLE_THRESHOLD_COEFFICIENT = 3;
    constexpr int32_t POSTURE_INTERVAL = 100000000; // 100ms
    constexpr int32_t MOBILE_ROTATION_CHECK_UP_BEGIN = 330;
    constexpr int32_t MOBILE_ROTATION_CHECK_UP_END = 30;
    constexpr int32_t MOBILE_ROTATION_CHECK_RIGHT_BEGIN = 60;
    constexpr int32_t MOBILE_ROTATION_CHECK_RIGHT_END = 120;
    constexpr int32_t MOBILE_ROTATION_CHECK_DOWN_BEGIN = 150;
    constexpr int32_t MOBILE_ROTATION_CHECK_DOWN_END = 210;
    constexpr int32_t MOBILE_ROTATION_CHECK_LEFT_BEGIN = 240;
    constexpr int32_t MOBILE_ROTATION_CHECK_LEFT_END = 300;

    constexpr int32_t INVALID_USER_ID = -1;

    constexpr int32_t REAR_MOUNTED_LENS  = 1;

    constexpr float LAYOUT_MIDDLE = 0.5f;

    constexpr int32_t DEGREE_CONSTANT_90 = 90;
    constexpr int32_t DEGREE_CONSTANT_180 = 180;
    constexpr int32_t DEGREE_CONSTANT_360 = 360;

    constexpr int32_t TRACKING_STATE_TIME = 500;    // ms

    constexpr float TRACKING_LOST_CHECK = 0.0001f;
    constexpr float OFFSET_VALUE_BASE = 0.02f;
    constexpr float OFFSET_VALUE_BASE_1 = 0.01f;
    constexpr float OFFSET_VALUE_MAX = 0.3f;
    constexpr float OFFSET_VALUE_MIN = -0.3f;
    constexpr float MIDDLE_VALUE_HORIZONTAL = 0.5f;
    constexpr float MIDDLE_MAX = 0.55f;
    constexpr float MIDDLE_MIN = 0.45f;
    constexpr float FACE_OFFSET = 0.1f;
    constexpr float BODY_OFFSET = 0.1f;
    constexpr float FACE_PARAM_OFFSET = 0.4f;
    constexpr int16_t STICK_BASE = 300;
    constexpr float UP_LIMIT = 1.2f;
    constexpr float DOWN_LIMIT = 0.2f;
    constexpr float UP_HORIZONTAL = 0.2f;
    constexpr float DOWN_HORIZONTAL = -0.2f;
    static const std::set<int32_t> FOCUS_MODE_WHITELIST = { 1 };
    static const std::set<int32_t> SESSION_MODE_WHITELIST = {
        static_cast<int32_t>(CameraStandard::SceneMode::NORMAL),    // 0
        static_cast<int32_t>(CameraStandard::SceneMode::CAPTURE),   // 1
        static_cast<int32_t>(CameraStandard::SceneMode::VIDEO),     // 2
        static_cast<int32_t>(CameraStandard::SceneMode::PORTRAIT),  // 3
        static_cast<int32_t>(CameraStandard::SceneMode::CINEMATIC_VIDEO),   // 24
    };

    const std::string SEND_CAMERA_INFO_TASK_NAME = "sendCameraInfoTaskName";
    constexpr int32_t SEND_CAMERA_INFO_TASK_DELAY = 500;

    constexpr float OHOS_CAMERA_VIDEO_STABILIZATION_HIGH_CUT = 0.6f;
    constexpr float OHOS_CAMERA_VIDEO_STABILIZATION_AUTO_CUT = 0.8f;
    static const std::set<int32_t> VIDEO_STABILIZATION_WHITELIST = {
        static_cast<int32_t>(CameraStandard::SceneMode::VIDEO),     // 2
        static_cast<int32_t>(CameraStandard::SceneMode::CINEMATIC_VIDEO),   // 24
    };

    static constexpr const char* SEARCH_TARGET_TASK_NAME = "searchTargetTaskName";
    constexpr float ROTATE_LIMITED_MAX = 3.14f;
    constexpr float ROTATE_LIMITED_MIN = -3.14f;
    constexpr float PI = 3.1415926f;
    constexpr int32_t ROTATE_TO_START_TIME_USED = 500; // ms
    constexpr int32_t SEARCH_TARGET_ROTATE_TO_START_WAIT_TME = 1; // s
    constexpr int32_t SEARCH_TARGET_TASK_DURATION = 500; // ms
    constexpr int32_t SEARCH_TARGET_TASK_INTERVAL = 200; // ms
    constexpr float SEARCH_TARGET_ROTATE_SPEED = 3.14 / 4; // rad/s
    constexpr float SEARCH_TARGET_ROTATE_TIMES =
            6.28 / (SEARCH_TARGET_ROTATE_SPEED * SEARCH_TARGET_TASK_DURATION / 1000 /
            SEARCH_TARGET_TASK_DURATION * SEARCH_TARGET_TASK_INTERVAL);

    const std::string UPDATE_ACTION_CONTROL_TASK_NAME = "update_action_control_task";
    constexpr int32_t UPDATE_ACTION_CONTROL_TASK_DELAY  = 500 * 3;
    constexpr float OFFSET_VALUE = 0.2f;
    constexpr int32_t ACTION_CONTROL_TIMEOUT = 2000;
    constexpr int32_t TRACKING_PARAM_LOST_DELAY = 200; // ms

    constexpr int32_t MAX_PAUSED_FRAME = 10;

    constexpr int32_t META_DATA_SIZE = 2;
#ifdef MECHBODY_CONTROLLER_EXTENDED
    const std::string PREDICTION_TASK_NAME = "PredictionTaskName";
    constexpr int32_t PREDICTION_TASK_DELAY = 100; // ms
    int32_t g_predictionIgnoredFrame = 0;
    constexpr int32_t PREDICTION_IGNORED_FRAME_MAX = 8;
#endif
}

McCameraTrackingController& McCameraTrackingController::GetInstance()
{
    static auto instance = new McCameraTrackingController();
    return *instance;
}

McCameraTrackingController::McCameraTrackingController()
{
    auto runner = AppExecFwk::EventRunner::Create("McCameraTrackingController");
    eventHandler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
}

void McCameraTrackingController::Init()
{
    HILOGI("start");
    std::lock_guard<std::mutex> lock(cameraTrackingControllerInitMutex_);
    if (autoCenterThread_ != nullptr && autoCenterThread_->joinable()) {
        HILOGW("Init: autoCenterThread_ still joinable, join first to avoid terminate.");
        startAutoCenterChecker_.store(false);
        autoCenterThread_->join();
        autoCenterThread_ = nullptr;
    }
    SubscribeEventUtils::GetInstance().Init();
    RegisterTrackingListener();
    RegisterSensorListener();
    #ifdef MECHBODY_CONTROLLER_EXTENDED
        if (!MechbodyAdapterUtils::IsSupportBackground()) {
            HILOGI("Do not support background tracking event!");
            return;
        }
        int8_t deviceType = -1;
        {
            std::lock_guard<std::mutex> mgrLock(MechBodyControllerService::GetInstance().motionManagersMutex);
            for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
                int32_t mechId = item.first;
                auto motionManager = item.second;

                if (!motionManager) {
                    HILOGE("MotionManager not exists; mechId: %{public}d", mechId);
                    continue;
                }
                deviceType = motionManager->GetDeviceType();
            }
        }
        HILOGI("MotionManager deviceType: %{public}d", deviceType);
        MechbodyAdapterUtils::RegisterBackgroundTracking(
            [this](TrackingFrameParams trackingFrameParams) mutable {
                HandleTrackingFrame(std::move(trackingFrameParams));
            }, deviceType);
    #endif
    startAutoCenterChecker_.store(true);
    autoCenterThread_ = std::make_unique<std::thread>(&McCameraTrackingController::AutoCenterChecker, this);
    HILOGI("end");
}

void McCameraTrackingController::HandleTrackingFrame(TrackingFrameParams trackingFrameParams)
{
    auto params = std::make_shared<TrackingFrameParams>(trackingFrameParams);
    CalcRoiRotate(params, sensorRotation_);
    TargetRoiOffset(params, sensorRotation_);
    params->objectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_OTHER);
    if (currentCameraInfo_ == nullptr) {
        HILOGW("currentCameraInfo_ is nullptr in HandleTrackingFrame.");
        return;
    }
    if (isCameraDisabled_.load()) {
        HILOGW("camera is disabled, skip tracking frame");
        return;
    }

    if (params->roi.width <= TRACKING_LOST_CHECK || params->roi.height <= TRACKING_LOST_CHECK) {
        HILOGW("Background tracking rect lost, width or height is zero.");
        return;
    }
    lastTrackingFrameTimeNs_.store(std::chrono::steady_clock::now().time_since_epoch().count());
    if (isAutoCentering_.load()) {
        HILOGI("Target detected during background auto center, reset auto centering flag.");
        isAutoCentering_.store(false);
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
            std::shared_ptr<MotionManager> motionManager = item.second;
            if (motionManager != nullptr) {
                motionManager->SetAutoCentering(false);
            }
        }
    }
    DispatchTrackingFrameToManagers(params);
}

void McCameraTrackingController::DispatchTrackingFrameToManagers(
    std::shared_ptr<TrackingFrameParams> &params)
{
    CameraInfoParams camInfo{currentCameraInfo_->fovHBasic, currentCameraInfo_->fovVBasic,
        currentCameraInfo_->zoomFactor, currentCameraInfo_->isRecording.load(std::memory_order_relaxed),
        CameraType::FRONT};
    ScreenInfoParams screenInfo{.isPortrait = IsVertical(sensorRotation_)};
    std::map<int32_t, std::shared_ptr<MotionManager>> mgrMap;
    {
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        mgrMap = MechBodyControllerService::GetInstance().motionManagers_;
    }

    for (const auto& item : mgrMap) {
        int32_t mechId = item.first;
        auto motionManager = item.second;
        if (!motionManager) {
            HILOGE("MotionManager not exists; mechId: %{public}d", mechId);
            continue;
        }
        int32_t retCam = motionManager->SetMechCameraInfo(camInfo);
        int32_t retScr = motionManager->SetMechScreenInfo(screenInfo);
        HILOGI("mech id: %{public}d result code: %{public}d, screenInfoResult %{public}d:", mechId, retCam, retScr);
        int32_t setRet = motionManager->SetMechCameraTrackingFrame(params);
        HILOGI("Set tracking info for mech id: %{public}d; result: %{public}s; code: %{public}d",
            mechId, setRet == ERR_OK ? "success" : "failed", setRet);
    }
}

// 严格复刻你原本if分支执行顺序、每一步运算完全不变
void McCameraTrackingController::CalcRoiRotate(std::shared_ptr<TrackingFrameParams>& params, MobileRotation rot)
{
    if (rot == MobileRotation::UP || rot == MobileRotation::LEFT) {
        params->roi.x = NUM_1 - params->roi.x;
        params->roi.y = NUM_1 - params->roi.y;
    }
    if (rot == MobileRotation::UP || rot == MobileRotation::DOWN) {
        float tmp = params->roi.x;
        params->roi.x = params->roi.y;
        params->roi.y = tmp;
        params->roi.x = NUM_1 - params->roi.x;
        params->roi.y = NUM_1 - params->roi.y;
    } else if (rot == MobileRotation::LEFT || rot == MobileRotation::RIGHT) {
        float tmp = params->roi.x;
        params->roi.x = params->roi.y;
        params->roi.y = tmp;
        params->roi.y = NUM_1 - params->roi.y;
        params->roi.x = NUM_1 - params->roi.x;
    }
}

// 分发时按设备构造跟踪帧：仅人脸帧 + WHEEL_BASE 且小艺前台时，在独立拷贝上做横竖屏偏移
std::shared_ptr<TrackingFrameParams> McCameraTrackingController::BuildDeviceTrackingParams(
    const std::shared_ptr<MotionManager> &motionManager,
    const std::shared_ptr<TrackingFrameParams> &params)
{
    std::shared_ptr<TrackingFrameParams> result = params;
    bool isFace = params->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE);
    if (isFace && motionManager != nullptr &&
        motionManager->GetDeviceType() == static_cast<uint8_t>(MechType::WHEEL_BASE) &&
        motionManager->IsCeliaForeground()) {
        result = std::make_shared<TrackingFrameParams>(*params);
        TargetRoiOffset(result, sensorRotation_);
        setTrackingLimit(result->roi);
    }
    result->objectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_OTHER);
    return result;
}

//由于体验问题对相机后台和小艺桌面精灵前台的人脸进行偏移人脸比例的0.4,使人脸和手机横屏/竖屏状态平行
void McCameraTrackingController::TargetRoiOffset(std::shared_ptr<TrackingFrameParams>& params, MobileRotation rot)
{
    if (params->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_BODY)) {
        if (rot == MobileRotation::UP || rot == MobileRotation::DOWN) {
            params->roi.x = params->roi.x - BODY_OFFSET;
        } else if (rot == MobileRotation::RIGHT || rot == MobileRotation::LEFT) {
            params->roi.y = params->roi.y + BODY_OFFSET;
        }
    } else if (params->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE)) {
        if (rot == MobileRotation::RIGHT) {
            params->roi.x = params->roi.x + FACE_PARAM_OFFSET*params->roi.width;
        } else if (rot == MobileRotation::LEFT) {
            params->roi.x = params->roi.x - FACE_PARAM_OFFSET*params->roi.width;
        }
    }
}

void McCameraTrackingController::UnInit()
{
    HILOGI("start");
    std::lock_guard<std::mutex> lock(cameraTrackingControllerInitMutex_);
    SubscribeEventUtils::GetInstance().UnInit();
    UnRegisterTrackingListener();
    UnRegisterSensorListener();
    #ifdef MECHBODY_CONTROLLER_EXTENDED
        if (MechbodyAdapterUtils::IsSupportBackground()) {
            HILOGI("UnRegister background tracking event!");
            MechbodyAdapterUtils::UnRegisterBackgroundTracking();
        }
    #endif
    if (eventHandler_ != nullptr) {
        eventHandler_->RemoveTask(SEND_CAMERA_INFO_TASK_NAME);
        eventHandler_->RemoveTask(UPDATE_ACTION_CONTROL_TASK_NAME);
        #ifdef MECHBODY_CONTROLLER_EXTENDED
            eventHandler_->RemoveTask(PREDICTION_TASK_NAME);
        #endif
    }
    startAutoCenterChecker_.store(false);
    if (autoCenterThread_ != nullptr && autoCenterThread_->joinable()) {
        autoCenterThread_->join();
        autoCenterThread_ = nullptr;
    }
    horizontal_ = 0.0f;
    vertical_ = 0.0f;
    sensorRotation_ = MobileRotation::INVALID;
    HILOGI("end");
}

void McCameraTrackingController::UserIdChangeCallback()
{
    HILOGI("start");
    UnRegisterTrackingListener();
    RegisterTrackingListener();
    HILOGI("end");
}

void McCameraTrackingController::HandleCameraDisabledChangeCallback(bool isCameraDisabled)
{
    HILOGI("start, isCameraDisabled=%{public}d", isCameraDisabled);
    isCameraDisabled_.store(isCameraDisabled);
    NotificationUtils::isCameraDisabled_.store(isCameraDisabled);
    if (isCameraDisabled) {
        NotificationUtils::CancelNotification(NotificationType::NOTIFICATION_TYPE_CONNECTED_CAPSULE);
    }
    HILOGI("end");
}

uint32_t McCameraTrackingController::GetTokenIdOfCurrentCameraInfo()
{
    if (currentCameraInfo_ == nullptr) {
        HILOGW("currentCameraInfo_ is nullptr; ");
        return 0;
    }
    return currentCameraInfo_->tokenId.load(std::memory_order_relaxed);
}

void McCameraTrackingController::UpdateCurrentCameraInfoByCaptureSessionInfo(
    const CameraStandard::CaptureSessionInfo& captureSessionInfo)
{
    if (currentCameraInfo_ == nullptr) {
        currentCameraInfo_ = std::make_shared<CameraInfo>();
    }
    currentCameraInfo_->tokenId.store(captureSessionInfo.callerTokenId, std::memory_order_relaxed);
    HILOGI("The app that is using the camera changes, app token id: %{public}s; ",
           GetAnonymUint32(currentCameraInfo_->tokenId.load(std::memory_order_relaxed)).c_str());
    for (const auto &item: captureSessionInfo.outputInfos) {
        if (item.type == CameraStandard::OutputType::VIDEO ||
            item.type == CameraStandard::OutputType::PREVIEW) {
            currentCameraInfo_->width = item.width;
            currentCameraInfo_->height = item.height;
            break;
        }
    }
    if (currentCameraInfo_->cameraType != (captureSessionInfo.position == REAR_MOUNTED_LENS
        ? CameraType::BACK : CameraType::FRONT)) {
        HILOGI("Back or Rront change.");
#ifdef MECHBODY_CONTROLLER_EXTENDED
        MechbodyAdapterUtils::ResetTrackingCore();
#endif
        horizontal_ = 0.0f;
        vertical_ = 0.0f;
        targetVertical_ = 0.0f;
        targetHorizontal_ = 0.0f;
    }
    currentCameraInfo_->sessionMode = captureSessionInfo.sessionMode;
    currentCameraInfo_->isRecording.store(
        captureSessionInfo.sessionMode == static_cast<int32_t>(CameraStandard::SceneMode::VIDEO) ||
        captureSessionInfo.sessionMode == static_cast<int32_t>(CameraStandard::SceneMode::CINEMATIC_VIDEO),
        std::memory_order_relaxed);
    currentCameraInfo_->cameraType =
        captureSessionInfo.position == REAR_MOUNTED_LENS ? CameraType::BACK : CameraType::FRONT;
    currentCameraInfo_->zoomFactor = captureSessionInfo.zoomInfo.zoomValue;
    currentCameraInfo_->equivalentFocus = captureSessionInfo.zoomInfo.equivalentFocus;
    currentCameraInfo_->videoStabilizationMode = captureSessionInfo.zoomInfo.videoStabilizationMode;
    currentCameraInfo_->isCameraOn.store(captureSessionInfo.sessionStatus, std::memory_order_relaxed);
    cameraMode_.store(static_cast<uint8_t>(currentCameraInfo_->sessionMode), std::memory_order_relaxed);
}

uint8_t McCameraTrackingController::GetCamereModeInfo()
{
    return cameraMode_.load(std::memory_order_relaxed);
}

int32_t McCameraTrackingController::OnMetadataInfo(const std::shared_ptr<OHOS::Camera::CameraMetadata>& result)
{
    if (result == nullptr) {
        HILOGE("%{public}s result nullptr", __FUNCTION__);
        return METADATA_INFO_IS_EMPTY;
    }
    camera_metadata_item_t item;
    int ret = Camera::FindCameraMetadataItem(result->get(), OHOS_STATUS_FOV_INFOS, &item);
    if (ret == CAM_META_SUCCESS && item.count == META_DATA_SIZE) {
        currentCameraInfo_->fovH = static_cast<uint8_t>(item.data.f[0]);
        currentCameraInfo_->fovV = static_cast<uint8_t>(item.data.f[1]);
        fovFromMetadata_.store(true, std::memory_order_relaxed);
        HILOGI("currentCameraInfo Get FOV: [%{public}f, %{public}f]",
            static_cast<double>(currentCameraInfo_->fovH),
            static_cast<double>(currentCameraInfo_->fovV));
        return ERR_OK;
    } else {
        fovFromMetadata_.store(false, std::memory_order_relaxed);
        HILOGI("Find Tag OHOS_STATUS_FOV_INFOS failed, ret: %{public}d, count: %{public}d",
            ret, item.count);
        return GET_FOV_INFO_TAG_FAILED;
    }
}

int32_t McCameraTrackingController::OnCaptureSessionConfiged(
    const CameraStandard::CaptureSessionInfo& captureSessionInfo)
{
    HILOGI("start");
    UpdateCurrentCameraInfoByCaptureSessionInfo(captureSessionInfo);
    ComputeFov();
    uint32_t currentTokenId = currentCameraInfo_->tokenId.load(std::memory_order_relaxed);
    if (currentTokenId != 0) {
        UpdateMotionManagers();
        bool isTrackingEnabledFlag = false;
        {
            std::lock_guard<std::mutex> lock(appSettingsMutex_);
            if (!appSettings.empty() && appSettings.find(currentTokenId) != appSettings.end()) {
                HILOGI("The application settings trackingEnable is not empty.");
                isTrackingEnabledFlag = appSettings[currentTokenId]->isTrackingEnabled;
            } else {
                isTrackingEnabledFlag = true;
            }
        }
        SetTrackingEnabled(currentTokenId, isTrackingEnabledFlag);
        UpdateActionControl();
        if (isTrackingEnabledFlag) {
            // only set app enable flag
            // need query device enable flag
            MechBodyControllerService::JudgeDeviceEnableSwitchAndReportFocustrackingStartEvent(
                currentTokenId);
        }
    }
    HILOGI("end");
    return ERR_OK;
}

int32_t McCameraTrackingController::OnZoomInfoChange(int32_t sessionid, const CameraStandard::ZoomInfo& zoomInfo)
{
    HILOGI("start");
    if (currentCameraInfo_ == nullptr) {
        HILOGW("currentCameraInfo_ is nullptr; ");
        return CAMERA_INFO_IS_EMPTY;
    }
    currentCameraInfo_->zoomFactor = zoomInfo.zoomValue;
    currentCameraInfo_->equivalentFocus = zoomInfo.equivalentFocus;
    currentCameraInfo_->videoStabilizationMode = zoomInfo.videoStabilizationMode;
    if (zoomInfo.focusMode >= 0) {
        currentCameraInfo_->focusMode = zoomInfo.focusMode;
    }
    if (currentCameraInfo_->tokenId.load(std::memory_order_relaxed) != 0 && ComputeFov() == ERR_OK) {
        UpdateMotionManagers();
        UpdateActionControl();
    }
    HILOGI("end");
    return ERR_OK;
}

int32_t McCameraTrackingController::ComputeFov()
{
    if (currentCameraInfo_ == nullptr) {
        HILOGW("currentCameraInfo_ is nullptr; ");
        return CAMERA_INFO_IS_EMPTY;
    }
    float sensorWidthCut = 0.0f;
    float sensorHighCut = 0.0f;
    SensorCutForVideoMode(sensorWidthCut, sensorHighCut);
    auto focus = static_cast<float >(currentCameraInfo_->equivalentFocus);
    float fovA = DOUBLE *
        std::round(RadToDegree(std::atan(sensorWidthCut / (DOUBLE * focus * currentCameraInfo_->zoomFactor))));
    float fovABasic = DOUBLE * std::round(RadToDegree(std::atan(sensorWidthCut / (DOUBLE * focus))));
    float fovB = DOUBLE *
        std::round(RadToDegree(std::atan(sensorHighCut / (DOUBLE * focus * currentCameraInfo_->zoomFactor))));
    float fovBBasic = DOUBLE * std::round(RadToDegree(std::atan(sensorHighCut / (DOUBLE * focus))));
    float shortSide = (fovA < fovB) ? fovA : fovB;
    float shortSideBasic = (fovA < fovB) ? fovABasic : fovBBasic;
    float longSide = (fovA < fovB) ? fovB : fovA;
    float longSideBasic = (fovA < fovB) ? fovBBasic : fovABasic;
    if (!fovFromMetadata_.load(std::memory_order_relaxed)) {
        if (sensorRotation_ == MobileRotation::UP || sensorRotation_ == MobileRotation::DOWN) {
            currentCameraInfo_->fovH = static_cast<uint8_t>(shortSide);
            currentCameraInfo_->fovV = static_cast<uint8_t>(longSide);
        } else {
            currentCameraInfo_->fovH = static_cast<uint8_t>(longSide);
            currentCameraInfo_->fovV = static_cast<uint8_t>(shortSide);
        }
    }
    currentCameraInfo_->fovHBasic = static_cast<uint8_t>(shortSideBasic);
    currentCameraInfo_->fovVBasic = static_cast<uint8_t>(longSideBasic);
    HILOGI("current camera info: %{public}s", currentCameraInfo_->ToString().c_str());
    return ERR_OK;
}

void McCameraTrackingController::SensorCutForVideoMode(float &sensorWidthCut, float &sensorHighCut)
{
    float sensorRatio = currentCameraInfo_->sensorHeight != 0 ?
        currentCameraInfo_->sensorWidth / currentCameraInfo_->sensorHeight : 0;
    float viewRatio = currentCameraInfo_->height > 0 ?
        static_cast<float>(currentCameraInfo_->width) / static_cast<float>(currentCameraInfo_->height) : 0;

    if (sensorRatio > viewRatio) {
        sensorHighCut = currentCameraInfo_->sensorHeight;
        sensorWidthCut = currentCameraInfo_->sensorHeight * viewRatio;
    } else {
        sensorWidthCut = currentCameraInfo_->sensorWidth;
        sensorHighCut = currentCameraInfo_->sensorWidth / (viewRatio > 0 ? viewRatio : 1);
    }
    if (VIDEO_STABILIZATION_WHITELIST.find(currentCameraInfo_->sessionMode) != VIDEO_STABILIZATION_WHITELIST.end()) {
        if (currentCameraInfo_->videoStabilizationMode ==
            static_cast<int32_t>(CameraVideoStabilizationMode::OHOS_CAMERA_VIDEO_STABILIZATION_AUTO)) {
            sensorWidthCut *= OHOS_CAMERA_VIDEO_STABILIZATION_AUTO_CUT;
            sensorHighCut *= OHOS_CAMERA_VIDEO_STABILIZATION_AUTO_CUT;
        }
        if (currentCameraInfo_->videoStabilizationMode ==
            static_cast<int32_t>(CameraVideoStabilizationMode::OHOS_CAMERA_VIDEO_STABILIZATION_HIGH)) {
            sensorWidthCut *= OHOS_CAMERA_VIDEO_STABILIZATION_HIGH_CUT;
            sensorHighCut *= OHOS_CAMERA_VIDEO_STABILIZATION_HIGH_CUT;
        }
    }
}

int32_t McCameraTrackingController::OnSessionStatusChange(int32_t sessionid, bool status)
{
    HILOGI("start, status: %{public}s", status ? "true" : "false");
    if (currentCameraInfo_ == nullptr) {
        HILOGW("currentCameraInfo_ is nullptr; ");
        return CAMERA_INFO_IS_EMPTY;
    }
    currentCameraInfo_->isCameraOn.store(status, std::memory_order_relaxed);
    if (!status) {
        currentCameraInfo_->trackingTargetNum.store(0, std::memory_order_relaxed);
        isAutoCentering_.store(false);
        {
            std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
            for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
                std::shared_ptr<MotionManager> motionManager = item.second;
                if (motionManager != nullptr) {
                    motionManager->SetAutoCentering(false);
                }
            }
        }
        // ResetTrackingCore must be called outside motionManagersMutex:
        // RunTrackingCore holds mechAdapterMutex_ while its push callback waits on motionManagersMutex.
#ifdef MECHBODY_CONTROLLER_EXTENDED
        MechbodyAdapterUtils::ResetTrackingCore();
#endif
    } else {
        RefreshAutoCenterTimer();
    }
    UpdateActionControl();
    HILOGI("end");
    return ERR_OK;
}

bool McCameraTrackingController::IsCurrentFocus()
{
    HILOGD("Current focus is : %{public}d.", currentCameraInfo_->focusMode);
    return FOCUS_MODE_WHITELIST.find(currentCameraInfo_->focusMode) == FOCUS_MODE_WHITELIST.end();
}

int32_t McCameraTrackingController::UpdateMotionManagers()
{
    HILOGI("start");
    if (eventHandler_ != nullptr) {
        eventHandler_->RemoveTask(SEND_CAMERA_INFO_TASK_NAME);
        eventHandler_->PostTask([]() {
            McCameraTrackingController::GetInstance().UpdateMotionManagers();
            }, SEND_CAMERA_INFO_TASK_NAME, SEND_CAMERA_INFO_TASK_DELAY);
    }
    if (currentCameraInfo_ == nullptr) {
        HILOGE("currentCameraInfo_ is nullptr.");
        return ERR_INVALID_VALUE;
    }
    HILOGI("current camera info: %{public}s.", currentCameraInfo_->ToString().c_str());
    CameraInfoParams cameraInfoParams;
    cameraInfoParams.fovH = currentCameraInfo_->fovHBasic;
    cameraInfoParams.fovV = currentCameraInfo_->fovVBasic;
    cameraInfoParams.zoomFactor = currentCameraInfo_->zoomFactor;
    cameraInfoParams.isRecording = currentCameraInfo_->isRecording.load(std::memory_order_relaxed);
    cameraInfoParams.cameraType = currentCameraInfo_->cameraType;

    std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
    const auto& motionManagers = MechBodyControllerService::GetInstance().motionManagers_;
    for (const auto &item : motionManagers) {
        int32_t mechId = item.first;
        std::shared_ptr<MotionManager> motionManager = item.second;
        if (!motionManager) {
            HILOGE("MotionManager not exits; mechId: %{public}d", mechId);
            continue;
        }

        int32_t result = motionManager->SetMechCameraInfo(cameraInfoParams);
        HILOGI("mech id: %{public}d result code: %{public}d", mechId, result);
        if (result != ERR_OK) {
            (void)memset_s(&cameraInfoParams, sizeof(cameraInfoParams), 0, sizeof(cameraInfoParams));
            return result;
        }
    }
    (void)memset_s(&cameraInfoParams, sizeof(cameraInfoParams), 0, sizeof(cameraInfoParams));
    HILOGI("end");
    return ERR_OK;
}

void McCameraTrackingController::MechkitForecastDfxCurTime(int32_t ignoredFrameNum)
{
#ifdef MECHBODY_CONTROLLER_EXTENDED
    HILOGI("MechkitForecastDfxCurTime enter");
    if (ignoredFrameNum == PREDICTION_IGNORED_FRAME_MAX + 1) {
        trackingTimeCur_ = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now()).time_since_epoch().count());
        HILOGI("MechkitForecastDfxCurTime isTracking: %{public}lu", trackingTimeCur_);
    }

#endif
}

uint64_t McCameraTrackingController::GetPredictDfxCurTime()
{
    return trackingTimeCur_;
}

void McCameraTrackingController::LogDetectedObjects(CameraStandard::FocusTrackingMetaInfo &info)
{
    std::ostringstream oss;
    for (const auto& obj : info.GetDetectedObjects()) {
        oss << "Detected object ID: " << obj->GetObjectId() << ", Type: " << static_cast<int>(obj->GetType())
            << ", BBox: [" << obj->GetBoundingBox().topLeftX << ", " << obj->GetBoundingBox().topLeftY << ", "
            << obj->GetBoundingBox().width << ", " << obj->GetBoundingBox().height << "]" << ", Confidence: "
            << obj->GetConfidence() << ", isLockFocusTracked: " << (obj->IsLockFocusTracked() ? "true" : "false");
    }
    HILOGD("tracking object info: %{public}s", oss.str().c_str());
}

int32_t McCameraTrackingController::OnFocusTracking(CameraStandard::FocusTrackingMetaInfo &info)
{
    HILOGD("Tracking mode: %{public}d; Tracking region: [x: %{public}f, y: %{public}f, width: %{public}f,"
           " height: %{public}f];  Tracking object ID: %{public}d",
           info.GetTrackingMode(), info.GetTrackingRegion().topLeftX, info.GetTrackingRegion().topLeftY,
           info.GetTrackingRegion().width, info.GetTrackingRegion().height, info.GetTrackingObjectId());

    LogDetectedObjects(info);

    std::shared_ptr<TrackingFrameParams> trackingParams = BuildTrackingParams(info);
    if (!trackingParams) {
        HILOGE("Failed to build tracking params");
        return ERR_OK;
    }
    trackingParams->cameraType = currentCameraInfo_->cameraType;
    HILOGD("tracking param: %{public}s", trackingParams->ToString().c_str());
#ifdef MECHBODY_CONTROLLER_EXTENDED
    int32_t objectId = info.GetTrackingObjectId();
    if (trackingParams->roi.x > 0 || trackingParams->roi.y > 0) {
        g_predictionIgnoredFrame = 0;
        HILOGD("DoPrediction now with invalid data.");
        return DoPrediction(trackingParams, objectId);
    } else {
        if (eventHandler_ != nullptr) {
            eventHandler_->RemoveTask(PREDICTION_TASK_NAME);
            g_predictionIgnoredFrame ++;
            if (g_predictionIgnoredFrame > PREDICTION_IGNORED_FRAME_MAX) {
                MechkitForecastDfxCurTime(g_predictionIgnoredFrame);
                return DoPrediction(trackingParams, objectId);
            }
            HILOGI("DoPrediction now with invalid data delay.");
            eventHandler_->PostTask([this, trackingParams, objectId] () mutable {
                    DoPrediction(trackingParams, objectId);
                }, PREDICTION_TASK_NAME, PREDICTION_TASK_DELAY);
        }
        return ERR_OK;
    }
#else
    if (trackingParams->roi.width <= TRACKING_LOST_CHECK || trackingParams->roi.height <= TRACKING_LOST_CHECK) {
        HILOGW("tracking rect lost, width or height is zero.");
        return ERR_OK;
    }
    AdjustOffset(trackingParams, currentCameraInfo_->cameraType);
    return UpdateMotionsWithTrackingData(trackingParams, info.GetTrackingObjectId());
#endif
}

int32_t McCameraTrackingController::DoPrediction(std::shared_ptr<TrackingFrameParams> &trackingParams,
    int32_t &objectId)
{
#ifdef MECHBODY_CONTROLLER_EXTENDED
    HILOGD("Start RunTrackingCore.");
    int32_t res = MechbodyAdapterUtils::RunTrackingCore(trackingParams->roi.x, trackingParams->roi.y,
        trackingParams->roi.width, trackingParams->roi.height,
        [this, trackingParams, objectId](float resultX, float resultY) mutable {
            trackingParams->roi.x = resultX;
            trackingParams->roi.y = resultY;
            HILOGD("tracking param after: %{public}s", trackingParams->ToString().c_str());
            if (trackingParams->roi.width > TRACKING_LOST_CHECK || trackingParams->roi.height > TRACKING_LOST_CHECK) {
                AdjustOffset(trackingParams, this->currentCameraInfo_->cameraType);
                HILOGD("tracking param offset: %{public}s", trackingParams->ToString().c_str());
            }
            UpdateMotionsWithTrackingData(trackingParams, objectId);
        });
    return res;
#else
    return ERR_OK;
#endif
}

std::shared_ptr<TrackingFrameParams> McCameraTrackingController::BuildTrackingParams(
    CameraStandard::FocusTrackingMetaInfo &info)
{
    CameraStandard::Rect trackingRegion = info.GetTrackingRegion();
    uint64_t currentTime = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()).time_since_epoch().count());
    std::shared_ptr<TrackingFrameParams> trackingFrameParams = std::make_shared<TrackingFrameParams>();
    trackingFrameParams->confidence = ConfidenceLevel::HIGH;
    trackingFrameParams->targetId = info.GetTrackingObjectId();
    trackingFrameParams->timeStamp = currentTime;
    trackingFrameParams->fovV = currentCameraInfo_->fovV;
    trackingFrameParams->fovH = currentCameraInfo_->fovH;
    trackingFrameParams->isRecording = currentCameraInfo_->isRecording.load(std::memory_order_relaxed);
    trackingFrameParams->timeDelay = 0;
    trackingFrameParams->objectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE);
    sptr<CameraStandard::MetadataObject> targetObject;
    std::vector<sptr<CameraStandard::MetadataObject>> detectedObjects = info.GetDetectedObjects();
    if (GetTrackingTarget(trackingRegion, detectedObjects, info.GetTrackingObjectId(), targetObject) ==
        ERR_OK && targetObject != nullptr) {
        trackingFrameParams->targetId = targetObject->GetObjectId();
        CameraStandard::MetadataObjectType objectType = targetObject->GetType();
        ConvertObjectType(objectType, trackingFrameParams->objectType);
        CameraStandard::Rect targetRect = targetObject->GetBoundingBox();
        trackingRect_ = targetRect;
        UpdateROI(trackingFrameParams, targetRect);
    }
    HILOGD("trackingFrameParams param: %{public}s", trackingFrameParams->ToString().c_str());
    uint64_t lastTrackingTargetNum = currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed);
    currentCameraInfo_->trackingTargetNum.store(detectedObjects.size(), std::memory_order_relaxed);
    HandleSearchTargetStop();
    HandleTrackingTargetDetected(lastTrackingTargetNum, currentTime);
    if (CinematicVideoModeTrackingTargetFilter(info, trackingFrameParams) != ERR_OK) {
        HILOGE("CinematicVideoMode check failed, ignore frame");
        return nullptr;
    }
    trackingFrameParams->timeStamp = currentTime;
    std::atomic_store(&lastTrackingFrame_, trackingFrameParams);
    lastTrackingRect_ = trackingRect_;
    return trackingFrameParams;
}

void McCameraTrackingController::HandleSearchTargetStop()
{
    if (currentCameraInfo_->searchingTarget.load(std::memory_order_relaxed) &&
        currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed) > 0) {
        HILOGE("Stop searching, camera info: %{public}s", currentCameraInfo_->ToString().c_str());
        SearchTargetRotateFinish(SEARCH_TARGET_TASK_NAME);
        eventHandler_->PostTask([this]() {
            SearchTargetStop();
            }, SEARCH_TARGET_TASK_NAME);
    }
}

void McCameraTrackingController::HandleTrackingTargetDetected(uint64_t lastTrackingTargetNum, uint64_t currentTime)
{
    auto lastFrame = std::atomic_load(&lastTrackingFrame_);
    if ((lastTrackingTargetNum == 0 && currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed) > 0) ||
        (lastFrame != nullptr && lastFrame->timeStamp <= currentTime &&
         currentTime - lastFrame->timeStamp >= TRACKING_PARAM_LOST_DELAY &&
         currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed) > 0)) {
        HILOGE("Tracking target detected, joystick disabled.");
        UpdateActionControl();
    }
}

int32_t McCameraTrackingController::CinematicVideoModeTrackingTargetFilter(
    CameraStandard::FocusTrackingMetaInfo &info, std::shared_ptr<TrackingFrameParams> &trackingParams)
{
    if (currentCameraInfo_->sessionMode != static_cast<int32_t>(CameraStandard::SceneMode::CINEMATIC_VIDEO) ||
        !isSalientDetectionLocked_.load(std::memory_order_relaxed)) {
        return ERR_OK;
    }
    auto lastFrame = std::atomic_load(&lastTrackingFrame_);
    if (lastFrame == nullptr) {
        HILOGE("lastTrackingFrame_ is null");
        return INVALID_TRACKING_TARGET;
    }
    HILOGI("current is CINEMATIC_VIDEO mode; last target id: %{public}d; original target id: %{public}d;"
           "tracking target id:%{public}d",
        lastFrame->targetId,
        info.GetTrackingObjectId(),
        trackingParams->targetId);
    if (info.GetTrackingMode() == CameraStandard::FocusTrackingMode::FOCUS_TRACKING_MODE_LOCKED &&
        std::abs(info.GetTrackingRegion().topLeftX - info.GetTrackingRegion().width) <= TRACKING_LOST_CHECK &&
        std::abs(info.GetTrackingRegion().topLeftY - info.GetTrackingRegion().height) <= TRACKING_LOST_CHECK) {
        HILOGE("FOCUS_TRACKING_MODE_LOCKED and tracking region is 0");
        return INVALID_TRACKING_TARGET;
    }

    if (lastFrame->targetId != trackingParams->targetId &&
        currentCameraInfo_->pauseFrameCount < MAX_PAUSED_FRAME) {
        bool isAllowedConversion = false;
        HILOGI("lastTrackingFrame type: %{public}d; trackingParams type:%{public}d",
            lastFrame->objectType,
            trackingParams->objectType);
        if (lastFrame->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_BODY) &&
            (trackingParams->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE) ||
                trackingParams->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_HEAD))) {
            isAllowedConversion = IsAllowedConversion(lastTrackingRect_, trackingRect_);
        } else if ((lastFrame->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE) &&
                       trackingParams->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_HEAD)) ||
                   (lastFrame->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_HEAD) &&
                       trackingParams->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE))) {
            isAllowedConversion = IsAllowedConversion(lastTrackingRect_, trackingRect_);
        }
        if (!isAllowedConversion) {
            currentCameraInfo_->pauseFrameCount++;
            HILOGE("Tracking target changed and not allowed, pause count: %{public}d",
                currentCameraInfo_->pauseFrameCount);
            return INVALID_TRACKING_TARGET;
        }
    }
    HILOGI("Tracking");
    currentCameraInfo_->pauseFrameCount = 0;
    return ERR_OK;
}


void McCameraTrackingController::UpdateROI(std::shared_ptr<TrackingFrameParams> &trackingFrameParams,
    CameraStandard::Rect &rect)
{
    HILOGD("rect info, topx: %{public}f; topy: %{public}f;width: %{public}f; height: %{public}f", rect.topLeftX,
        rect.topLeftY, rect.width, rect.height);
    if (trackingFrameParams == nullptr) {
        HILOGW("trackingFrameParams is nullptr.");
        return;
    }
    if ((rect.topLeftX < TRACKING_LOST_CHECK && rect.topLeftY < TRACKING_LOST_CHECK) ||
            rect.width < TRACKING_LOST_CHECK || rect.height < TRACKING_LOST_CHECK) {
        trackingFrameParams->roi = {0.0f, 0.0f, 0.0f, 0.0f};
        return;
    }
    trackingFrameParams->roi.width = rect.width - rect.topLeftX;
    trackingFrameParams->roi.height = rect.height - rect.topLeftY;
    if (trackingFrameParams->roi.width < 0 || trackingFrameParams->roi.height < 0) {
        HILOGE("Invalid roi size, width: %{public}f, height: %{public}f",
            trackingFrameParams->roi.width, trackingFrameParams->roi.height);
        trackingFrameParams->roi = {0.0f, 0.0f, 0.0f, 0.0f};
        return;
    }

    AdjustROI(trackingFrameParams->roi, rect, currentCameraInfo_->cameraType, sensorRotation_);
    HILOGD("roi info, roi.x: %{public}f; roi.y: %{public}f", trackingFrameParams->roi.x, trackingFrameParams->roi.y);
}

int32_t McCameraTrackingController::UpdateMotionsWithTrackingData(
    const std::shared_ptr<TrackingFrameParams> &params, int32_t trackingObjectId)
{
    if (params == nullptr) {
        HILOGW("Params is null for tracking ID: %{public}d", trackingObjectId);
        return ERR_OK;
    }
    if (currentCameraInfo_ == nullptr) {
        HILOGE("currentCameraInfo_ is nullptr.");
        return CAMERA_INFO_IS_EMPTY;
    }
    bool isEnableTrackingMode =
            SESSION_MODE_WHITELIST.find(currentCameraInfo_->sessionMode) != SESSION_MODE_WHITELIST.end();
    if (!currentCameraInfo_->currentTrackingEnable.load(std::memory_order_acquire) || IsCurrentFocus() ||
        !isEnableTrackingMode) {
        HILOGW("current tracking is not enabled");
        return ERR_OK;
    }
    lastTrackingFrameTimeNs_.store(std::chrono::steady_clock::now().time_since_epoch().count());
    if (isAutoCentering_.load()) {
        HILOGI("Target detected during auto center, reset auto centering flag.");
        isAutoCentering_.store(false);
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
            std::shared_ptr<MotionManager> motionManager = item.second;
            if (motionManager != nullptr) {
                motionManager->SetAutoCentering(false);
            }
        }
    }
    HILOGD("tracking frame info: %{public}s", params->ToString().c_str());

    std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
    for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
        int32_t mechId = item.first;
        std::shared_ptr<MotionManager> motionManager = item.second;
        if (motionManager == nullptr) {
            HILOGE("MotionManager not exists; mechId: %{public}d", mechId);
            continue;
        }
        int32_t setResult = motionManager->SetMechCameraTrackingFrame(
            BuildDeviceTrackingParams(motionManager, params));
        HILOGD("Set tracking info for mech id: %{public}d; result: %{public}s; code: %{public}d",
               mechId, setResult == ERR_OK ? "success" : "failed", setResult);
    }
    return ERR_OK;
}

int32_t McCameraTrackingController::SetTrackingEnabled(const uint32_t &tokenId, bool isEnabled)
{
    std::lock_guard<std::mutex> lock(appSettingsMutex_);
    if (appSettings.find(tokenId) == appSettings.end()) {
        std::shared_ptr<AppSetting> appSetting = std::make_shared<AppSetting>();
        appSettings[tokenId] = appSetting;
    }
    HILOGI("update tracking enable");
    appSettings[tokenId]->isTrackingEnabled = isEnabled;
    if (isEnabled) {
        RefreshAutoCenterTimer();
    }
    currentCameraInfo_->currentTrackingEnable.store(isEnabled, std::memory_order_release);
    if (!isEnabled) {
        isAutoCentering_.store(false);
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
            std::shared_ptr<MotionManager> motionManager = item.second;
            if (motionManager != nullptr) {
                motionManager->SetAutoCentering(false);
            }
        }
    }
    return ERR_OK;
}

int32_t McCameraTrackingController::GetTrackingEnabled(const uint32_t &tokenId, bool &isEnabled)
{
    std::lock_guard<std::mutex> lock(appSettingsMutex_);
    if (appSettings.find(tokenId) == appSettings.end()) {
        HILOGE("No configuration information is saved. app token id: %{public}s;", GetAnonymUint32(tokenId).c_str());
        isEnabled = true;
        return ERR_OK;
    }
    std::shared_ptr<AppSetting> setting = appSettings[tokenId];
    isEnabled = setting->isTrackingEnabled;
    return ERR_OK;
}

int32_t McCameraTrackingController::RegisterTrackingEventCallback(const uint32_t &tokenId,
    sptr <IRemoteObject> callback)
{
    HILOGI("start, tokenid: %{public}s;", GetAnonymUint32(tokenId).c_str());
    sptr <MechControllerIpcDeathListener> diedListener = new MechControllerIpcDeathListener();
    diedListener->tokenId_ = tokenId;
    diedListener->objectType_ = RemoteObjectType::TRACKING_EVENT_CALLBACK;
    CHECK_POINTER_RETURN_VALUE(callback, INVALID_PARAMETERS_ERR, "callback");
    callback->AddDeathRecipient(diedListener);
    {
        std::lock_guard<std::mutex> lock(trackingEventCallbackMutex_);
        trackingEventCallback_[tokenId] = callback;
    }
    HILOGI("callback add success, tokenid: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
}

int32_t McCameraTrackingController::UnRegisterTrackingEventCallback(const uint32_t &tokenId)
{
    HILOGI("start, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    std::lock_guard<std::mutex> lock(trackingEventCallbackMutex_);
    trackingEventCallback_.erase(tokenId);
    HILOGI("callback remove success, tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    return ERR_OK;
}

void McCameraTrackingController::UpdateTrackingEventState(const TrackingEvent &event)
{
    if (event == TrackingEvent::CAMERA_TRACKING_USER_ENABLED) {
        NotificationUtils::isTrackingEnabled_ = true;
        bool retSet = OHOS::system::SetParameter(PARAM_TRACKING_ENABLED, "1");
        HILOGI("set tacking enabled flag ret: %{public}d", retSet);
        isAutoCentering_.store(false);
    } else if (event == TrackingEvent::CAMERA_TRACKING_USER_DISABLED) {
        NotificationUtils::isTrackingEnabled_ = false;
        bool retSet = OHOS::system::SetParameter(PARAM_TRACKING_ENABLED, "0");
        HILOGI("set tacking enabled flag ret: %{public}d", retSet);
    }
    if (NotificationUtils::isSendConnectedCapsule_.load()) {
        NotificationUtils::SendNotification(NotificationType::NOTIFICATION_TYPE_CONNECTED_CAPSULE);
    }
}

int32_t McCameraTrackingController::OnTrackingEvent(const int32_t &mechId, const TrackingEvent &event)
{
    HILOGI("start notify tracking event, mechId: %{public}d; event: %{public}d", mechId,
           static_cast<int32_t>(event));
    UpdateTrackingEventState(event);
    std::map<uint32_t, bool> appTrackingEnabledSnapshot;
    {
        std::lock_guard<std::mutex> appLock(appSettingsMutex_);
        for (const auto &entry : appSettings) {
            appTrackingEnabledSnapshot[entry.first] = entry.second->isTrackingEnabled;
        }
    }
    std::lock_guard<std::mutex> lock(trackingEventCallbackMutex_);
    for (const auto &item: trackingEventCallback_) {
        uint32_t tokenId = item.first;
        int32_t isTrackingEnableNum = static_cast<int32_t>(event);
        auto snapIt = appTrackingEnabledSnapshot.find(tokenId);
        if (event == TrackingEvent::CAMERA_TRACKING_USER_ENABLED &&
            snapIt != appTrackingEnabledSnapshot.end() && !snapIt->second) {
            HILOGE("App tracking enabled setting is false");
            isTrackingEnableNum = static_cast<int32_t>(TrackingEvent::CAMERA_TRACKING_USER_DISABLED);
        }
        HILOGI("notify tracking event to tokenId: %{public}s; isTrackingEnableNum: %{public}d",
            GetAnonymUint32(tokenId).c_str(), isTrackingEnableNum);
        sptr <IRemoteObject> callback = item.second;
        MessageParcel data;
        if (!data.WriteInterfaceToken(MECH_SERVICE_IPC_TOKEN) || !data.WriteInt32(mechId) ||
            !data.WriteInt32(isTrackingEnableNum)) {
            HILOGE("Write tracking event data failed.");
            continue;
        }
        MessageParcel reply;
        MessageOption option;
        CHECK_POINTER_RETURN_VALUE(callback, INVALID_PARAMETERS_ERR, "callback");
        int32_t error = callback->SendRequest(
            static_cast<uint32_t>(IMechBodyControllerCode::TRACKING_EVENT_CALLBACK), data, reply, option);
        HILOGI("notify tracking event to tokenId: %{public}s; result: %{public}s", GetAnonymUint32(tokenId).c_str(),
            error == ERR_NONE ? "success" : "failed");
    }
    return ERR_OK;
}

bool McCameraTrackingController::IsCurrentTrackingEnabled()
{
    bool deviceIsEnable = false;
    {
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        if (MechBodyControllerService::GetInstance().motionManagers_.empty()) {
            return currentCameraInfo_->currentTrackingEnable.load(std::memory_order_acquire);
        }
        for (auto it : MechBodyControllerService::GetInstance().motionManagers_) {
            int32_t mechId = it.first;
            std::shared_ptr<MotionManager> motionManager = it.second;
            if (motionManager == nullptr) {
                continue;
            }
            bool isEnabledTmp;
            motionManager->GetMechCameraTrackingEnabled(isEnabledTmp);
            HILOGI("got device tracking state, mech id: %{public}d; isEnable: %{public}s",
                   mechId, isEnabledTmp ? "true" : "false");
            deviceIsEnable |= isEnabledTmp;
        }
    }
    return currentCameraInfo_->currentTrackingEnable.load(std::memory_order_acquire) && deviceIsEnable;
}

int32_t McCameraTrackingController::UpdateActionControl()
{
    if (eventHandler_ != nullptr) {
        eventHandler_->RemoveTask(UPDATE_ACTION_CONTROL_TASK_NAME);
        eventHandler_->PostTask(
            [this]() {
                UpdateActionControl();
            },
            UPDATE_ACTION_CONTROL_TASK_NAME, UPDATE_ACTION_CONTROL_TASK_DELAY);
    }
    ActionControlParams actionControlParam;
    actionControlParam.controlReq = 0;
    actionControlParam.timeOut = ACTION_CONTROL_TIMEOUT;
    actionControlParam.yawControl = 0;
    actionControlParam.pitchControl = 0;
    actionControlParam.rollControl = 0;
    uint64_t currentTime = static_cast<uint64_t>
        (std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::system_clock::now())
            .time_since_epoch().count());
    auto lastFrame = std::atomic_load(&lastTrackingFrame_);
    uint64_t lastTrackingTimeStamp = 0;
    if (lastFrame != nullptr) {
        lastTrackingTimeStamp = lastFrame->timeStamp;
    }
    if (currentCameraInfo_ != nullptr &&
        currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed) > 0 &&
        lastFrame != nullptr && lastTrackingTimeStamp <= currentTime &&
        currentTime - lastTrackingTimeStamp < TRACKING_PARAM_LOST_DELAY &&
        IsCurrentTrackingEnabled()) {
        actionControlParam.controlReq = 1;
        actionControlParam.yawControl = 1;
        actionControlParam.pitchControl = 1;
        actionControlParam.rollControl = 1;
    }
    HILOGI("actionControlParam: %{public}s", actionControlParam.ToString().c_str());
    {
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        for (const auto &item : MechBodyControllerService::GetInstance().motionManagers_) {
            int32_t mechId = item.first;
            std::shared_ptr motionManager = item.second;
            if (motionManager == nullptr) {
                HILOGE("MotionManager not exists; mechId: %{public}d", mechId);
                continue;
            }
            int32_t controlResult = motionManager->ActionGimbalFeatureControl(actionControlParam);
            HILOGI("action gimbal control Result: %{public}s; code: %{public}d",
                   controlResult == ERR_OK ? "success" : "failed", controlResult);
        }
    }
    return ERR_OK;
}

int32_t McCameraTrackingController::SetStickOffset(const int16_t &stickX, const int16_t &stickY)
{
    HILOGI("before.horizontal_: %{public}f vertical_: %{public}f stickX: %{public}d stickY: %{public}d.",
        targetHorizontal_, targetVertical_, stickX, stickY);
    if (stickX > STICK_BASE) {
        targetHorizontal_ += OFFSET_VALUE_BASE;
    }
    if (stickX < -STICK_BASE) {
        targetHorizontal_ -= OFFSET_VALUE_BASE;
    }
    if (stickY > STICK_BASE) {
        targetVertical_ += OFFSET_VALUE_BASE;
    }
    if (stickY < -STICK_BASE) {
        targetVertical_ -= OFFSET_VALUE_BASE;
    }
    targetHorizontal_ = targetHorizontal_ > OFFSET_VALUE_MAX ? OFFSET_VALUE_MAX : targetHorizontal_;
    targetHorizontal_ = targetHorizontal_ < OFFSET_VALUE_MIN ? OFFSET_VALUE_MIN : targetHorizontal_;
    targetVertical_ = targetVertical_ > OFFSET_VALUE_MAX ? OFFSET_VALUE_MAX : targetVertical_;
    targetVertical_ = targetVertical_ < OFFSET_VALUE_MIN ? OFFSET_VALUE_MIN : targetVertical_;
    isStick_ = false;
    HILOGI("after.horizontal_: %{public}f vertical_: %{public}f.", targetHorizontal_, targetVertical_);
    return ERR_OK;
}

int32_t McCameraTrackingController::SetTrackingLayout(CameraTrackingLayout &cameraTrackingLayout)
{
    std::shared_ptr<LayoutParams> layoutParam = std::make_shared<LayoutParams>();
    layoutParam->isDefault = false;
    layoutParam->offsetX = LAYOUT_MIDDLE;
    layoutParam->offsetY = LAYOUT_MIDDLE;
    bool hasSuccess = false;
    {
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        std::map<int32_t, std::shared_ptr<MotionManager>> motionManagers =
            MechBodyControllerService::GetInstance().motionManagers_;
        for (const auto &item: motionManagers) {
            int32_t mechId = item.first;
            std::shared_ptr<MotionManager> motionManager = item.second;
            if (motionManager == nullptr) {
                HILOGE("motionManager not exist. mechId: %{public}d;", mechId);
                continue;
            }
            int32_t result = motionManager->SetMechCameraTrackingLayout(layoutParam);
            hasSuccess = hasSuccess || (result == ERR_OK);
            HILOGI("mech id: %{public}d result code: %{public}d, layout: %{public}s",
                   mechId, result, layoutParam->ToString().c_str());
        }
    }
    if (hasSuccess) {
        if (currentCameraInfo_ == nullptr) {
            HILOGE("currentCameraInfo_ is nullptr.");
            return CAMERA_INFO_IS_EMPTY;
        }
        currentCameraInfo_->currentCameraTrackingLayout = cameraTrackingLayout;
    }
    return hasSuccess ? ERR_OK : INVALID_TRACKING_LAYOUT;
}

int32_t McCameraTrackingController::SetTrackingLayout(const uint32_t &tokenId,
    CameraTrackingLayout &cameraTrackingLayout)
{
    HILOGI("tokenId: %{public}s;", GetAnonymUint32(tokenId).c_str());
    if (currentCameraInfo_ == nullptr) {
        HILOGE("currentCameraInfo_ is nullptr.");
        return CAMERA_INFO_IS_EMPTY;
    }
    currentCameraInfo_->currentCameraTrackingLayout = cameraTrackingLayout;
    horizontal_ = cameraTrackingLayout == CameraTrackingLayout::RIGHT ? OFFSET_VALUE
        : (cameraTrackingLayout == CameraTrackingLayout::LEFT ? -OFFSET_VALUE : 0.0f);
    targetHorizontal_ = horizontal_;
    targetVertical_ = 0.0f;
    vertical_ = 0.0f;
    OnTrackingEvent(0, TrackingEvent::CAMERA_TRACKING_LAYOUT_CHANGED);
    HILOGI("SetTrackingLayout horizontal_: %{public}f vertical_: %{public}f.", horizontal_, vertical_);
    return ERR_OK;
}

int32_t McCameraTrackingController::GetTrackingLayout(CameraTrackingLayout &cameraTrackingLayout)
{
    cameraTrackingLayout = horizontal_ + MIDDLE_VALUE_HORIZONTAL > MIDDLE_MAX ? CameraTrackingLayout::RIGHT
        : (horizontal_ + MIDDLE_VALUE_HORIZONTAL < MIDDLE_MIN ? CameraTrackingLayout::LEFT
        : CameraTrackingLayout::MIDDLE);

    currentCameraInfo_->currentCameraTrackingLayout = cameraTrackingLayout;
    return ERR_OK;
}

std::shared_ptr<MotionManager> McCameraTrackingController::GetFirstMotionManager()
{
    std::shared_ptr<MotionManager> motionManager;
    {
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        std::map<int32_t, std::shared_ptr<MotionManager>> motionManagers =
                MechBodyControllerService::GetInstance().motionManagers_;
        for (const auto &item: motionManagers) {
            motionManager = item.second;
            break;
        }
    }
    return motionManager;
}

int32_t McCameraTrackingController::SearchTarget(std::string &napiCmdId, uint32_t &tokenId,
    const std::shared_ptr<TargetInfo> &targetInfo, const std::shared_ptr<SearchParams> &searchParams)
{
    if (targetInfo == nullptr || searchParams == nullptr) {
        HILOGE("SEARCH_TARGET search param is nullptr");
        return INVALID_PARAMETERS_ERR;
    }
    HILOGI("SEARCH_TARGET start, cmdId: %{public}s; target info: %{public}s, search param: %{public}s",
           napiCmdId.c_str(), targetInfo->ToString().c_str(), searchParams->ToString().c_str());
    std::shared_ptr<MotionManager> motionManager = GetFirstMotionManager();
    if (motionManager == nullptr) {
        HILOGE("SEARCH_TARGET motion managers is empty, can not search target.");
        return NO_DEVICE_CONNECTED;
    }
    if (currentCameraInfo_ == nullptr) {
        HILOGE("currentCameraInfo_ is nullptr.");
        return CAMERA_INFO_IS_EMPTY;
    }
    uint64_t currentTrackingTargetNum = currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed);
    if (currentTrackingTargetNum > 0) {
        MechBodyControllerService::GetInstance().SearchTargetEnd(
            tokenId, napiCmdId, currentTrackingTargetNum);
        return ERR_OK;
    }
    // 搜索已在进行中，新请求不会生效（任务名互删导致其无法接管），立即结算本次请求避免其 Promise 悬挂
    if (currentCameraInfo_->searchingTarget.load(std::memory_order_relaxed)) {
        HILOGW("SEARCH_TARGET already in progress, settle the new request immediately, cmdId: %{public}s",
            napiCmdId.c_str());
        MechBodyControllerService::GetInstance().SearchTargetEnd(tokenId, napiCmdId, 0);
        return ERR_OK;
    }
    currentCameraInfo_->currentTrackingEnable.store(false, std::memory_order_release);
    RotateDegreeLimit limit;
    if (motionManager->GetRotationLimit(limit) != ERR_OK) {
        HILOGE("SEARCH_TARGET get device limited info failed.");
        return GET_LIMIT_INFO_FAILED;
    }

    std::shared_ptr<EulerAngles> currentPosition;
    if (motionManager->GetCurrentPosition(currentPosition) != ERR_OK) {
        HILOGE("SEARCH_TARGET get device limited info failed.");
        return GET_CURRENT_POSITION_FAILED;
    }
    RunSearchTarget(napiCmdId, tokenId, searchParams, limit, currentPosition);
    HILOGE("SEARCH_TARGET end.");
    return ERR_OK;
}

void McCameraTrackingController::RunSearchTarget(std::string &napiCmdId, uint32_t &tokenId,
    const std::shared_ptr<SearchParams> &searchParams, const RotateDegreeLimit &limit,
    const std::shared_ptr<EulerAngles> &currentPosition)
{
    float toLeft = std::min(std::abs(limit.negMax.yaw - (currentPosition->yaw - PI - PI)),
        std::abs(limit.negMax.yaw - currentPosition->yaw));
    float toRight = std::min(std::abs(limit.posMax.yaw - (currentPosition->yaw + PI + PI)),
        std::abs(limit.posMax.yaw - currentPosition->yaw));
    bool startFromNeg = (searchParams->direction == SearchDirection::DEFAULT && toLeft < toRight) ||
                        searchParams->direction == SearchDirection::RIGHTWARD;
    HILOGI("SEARCH_TARGET current position: %{public}s; limit: %{public}s; start search from: %{public}s",
        currentPosition->ToString().c_str(), limit.ToString().c_str(), startFromNeg ? "NEG" : "POS");
    if (limit.negMax.yaw > ROTATE_LIMITED_MIN || limit.posMax.yaw < ROTATE_LIMITED_MAX) {
        HILOGI("SEARCH_TARGET device has limited position, start from: %{public}s", startFromNeg ? "NEG" : "POS");
        ExecSearchTaskWithLimit(napiCmdId, tokenId, startFromNeg, limit);
    } else {
        int32_t searchTimes = 0;
        ExecSearchTask(napiCmdId, tokenId, startFromNeg, searchTimes);
    }
}

void McCameraTrackingController::SearchTargetRotateFinish(const std::string &cmdId)
{
    HILOGI("SEARCH_TARGET start");
    if (cmdId != SEARCH_TARGET_TASK_NAME) {
        return;
    }
    std::unique_lock<std::mutex> lock(searchTargetMutex_);
    searchTargetCv_.notify_all();
    HILOGI("SEARCH_TARGET end");
}

void McCameraTrackingController::SearchTargetStop()
{
    HILOGI("SEARCH_TARGET start");
    auto localCameraInfo = std::atomic_load(&currentCameraInfo_);
    if (localCameraInfo == nullptr || !localCameraInfo->searchingTarget.load(std::memory_order_relaxed)) {
        HILOGI("SEARCH_TARGET search target has stoped.");
        return;
    }
    localCameraInfo->searchingTarget.store(false, std::memory_order_relaxed);
    if (eventHandler_ != nullptr) {
        eventHandler_->RemoveTask(SEARCH_TARGET_TASK_NAME);
    }
    uint32_t tokenId = localCameraInfo->tokenId.load(std::memory_order_relaxed);
    HILOGI("SEARCH_TARGET camera info: %{public}s", localCameraInfo->ToString().c_str());
    bool isTrackingEnabled;
    {
        std::lock_guard<std::mutex> lock(appSettingsMutex_);
        isTrackingEnabled = (appSettings.find(tokenId) == appSettings.end()) ?
            true : appSettings[tokenId]->isTrackingEnabled;
    }
    SetTrackingEnabled(tokenId, isTrackingEnabled);
    MechBodyControllerService::GetInstance().SearchTargetEnd(
        tokenId, localCameraInfo->searchTargetNapiCmdId,
        localCameraInfo->trackingTargetNum.load(std::memory_order_relaxed));
    std::string taskId = SEARCH_TARGET_TASK_NAME;
    std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
    std::map<int32_t, std::shared_ptr<MotionManager>> motionManagers =
            MechBodyControllerService::GetInstance().motionManagers_;
    for (const auto &item: motionManagers) {
        int32_t mechId = item.first;
        std::shared_ptr<MotionManager> motionManager = item.second;
        if (motionManager == nullptr) {
            HILOGE("motionManager not exist. MechId: %{public}d;", mechId);
            continue;
        }
        int32_t result = motionManager->StopRotate(tokenId, taskId);
        HILOGI("mech id: %{public}d result code: %{public}d", mechId, result);
    }
    HILOGI("SEARCH_TARGET end");
}

std::shared_ptr<CameraInfo> McCameraTrackingController::GetCurrentCameraInfo() const
{
    return currentCameraInfo_;
}

bool McCameraTrackingController::IsVertical(MobileRotation sensorRotation)
{
    return sensorRotation == MobileRotation::UP || sensorRotation == MobileRotation::DOWN;
}

void McCameraTrackingController::SensorCallback(SensorEvent* event)
{
    if (event == nullptr) {
        HILOGE("event is nullptr;");
        return;
    }
    if (event->sensorTypeId != SENSOR_TYPE_ID_GRAVITY) {
        HILOGE("Unexpected sensor type: %{public}d", event->sensorTypeId);
        return;
    }
    GravityData* gravityData = reinterpret_cast<GravityData*>(event->data);
    MobileRotation sensorRotation = CalculateSensorRotation(gravityData);
    if (sensorRotation != MobileRotation::INVALID &&
        McCameraTrackingController::GetInstance().sensorRotation_ != sensorRotation) {
        HILOGI("update device position to: %{public}d;", static_cast<int32_t>(sensorRotation));
        McCameraTrackingController::GetInstance().horizontal_ = 0.0f;
        McCameraTrackingController::GetInstance().vertical_ = 0.0f;
        McCameraTrackingController::GetInstance().targetHorizontal_ = 0.0f;
        McCameraTrackingController::GetInstance().targetVertical_ = 0.0f;
        McCameraTrackingController::GetInstance().sensorRotation_ = sensorRotation;
        McCameraTrackingController::GetInstance().UpdateScreenInfo(sensorRotation);
        std::shared_ptr<CameraInfo> currentCameraInfo =
            McCameraTrackingController::GetInstance().GetCurrentCameraInfo();
        if (currentCameraInfo == nullptr) {
            HILOGE("currentCameraInfo is nullptr;");
            return;
        }
        if (currentCameraInfo->tokenId.load(std::memory_order_relaxed) != 0 &&
            McCameraTrackingController::GetInstance().ComputeFov() == ERR_OK) {
            McCameraTrackingController::GetInstance().UpdateMotionManagers();
        }
    }
}

MobileRotation McCameraTrackingController::CalculateSensorRotation(GravityData* gravityData)
{
    if (gravityData == nullptr) {
        return MobileRotation::UP;
    }
    float x = gravityData->x;
    float y = gravityData->y;
    float z = gravityData->z;

    if ((x * x + y * y) * VALID_INCLINATION_ANGLE_THRESHOLD_COEFFICIENT < z * z) {
        HILOGI("Calculate SensorRotation is INVALID!");
        return MobileRotation::INVALID;
    }

    int degree = DEGREE_CONSTANT_90 - static_cast<int>(round(std::atan2(y, -x) / M_PI * DEGREE_CONSTANT_180));
    int32_t sensorDegree = degree >= 0 ?
        degree % DEGREE_CONSTANT_360 : degree % DEGREE_CONSTANT_360 + DEGREE_CONSTANT_360;

    if (sensorDegree >= 0 &&
        (sensorDegree <= MOBILE_ROTATION_CHECK_UP_END || sensorDegree >= MOBILE_ROTATION_CHECK_UP_BEGIN)) {
        return MobileRotation::UP;
    } else if (sensorDegree >= MOBILE_ROTATION_CHECK_RIGHT_BEGIN && sensorDegree <= MOBILE_ROTATION_CHECK_RIGHT_END) {
        return MobileRotation::RIGHT;
    } else if (sensorDegree >= MOBILE_ROTATION_CHECK_DOWN_BEGIN && sensorDegree <= MOBILE_ROTATION_CHECK_DOWN_END) {
        return MobileRotation::DOWN;
    } else if (sensorDegree >= MOBILE_ROTATION_CHECK_LEFT_BEGIN && sensorDegree <= MOBILE_ROTATION_CHECK_LEFT_END) {
        return MobileRotation::LEFT;
    } else {
        return MobileRotation::UP;
    }
}

int32_t McCameraTrackingController::UpdateScreenInfo(MobileRotation sensorRotation)
{
    ScreenInfoParams screenInfoParam;
    screenInfoParam.isPortrait = IsVertical(sensorRotation);
    HILOGI("screenInfoParam isPortrait: %{public}d.", screenInfoParam.isPortrait);
    std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
    const auto& motionManagers = MechBodyControllerService::GetInstance().motionManagers_;
    if (motionManagers.empty()) {
        HILOGW("No motion managers available");
        return NO_DEVICE_CONNECTED;
    }
    bool hasSuccess = false;
    for (const auto &item : motionManagers) {
        int32_t mechId = item.first;
        std::shared_ptr<MotionManager> motionManager = item.second;
        if (!motionManager) {
            HILOGE("MotionManager not exits; mechId: %{public}d", mechId);
            continue;
        }
        int32_t screenInfoResult = motionManager->SetMechScreenInfo(screenInfoParam);
        HILOGI("mech id: %{public}d screenInfoResult: %{public}d", mechId, screenInfoResult);
        hasSuccess = hasSuccess || (screenInfoResult == ERR_OK);
    }
    return hasSuccess ? ERR_OK : OPERATION_FAILED;
}

void McCameraTrackingController::ConvertObjectType(CameraStandard::MetadataObjectType &cameraObjectType,
    uint8_t &mechObjectType)
{
    switch (cameraObjectType) {
        case CameraStandard::MetadataObjectType::FACE :
            mechObjectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE);
            break;
        case CameraStandard::MetadataObjectType::BASE_FACE_DETECTION :
            mechObjectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE);
            break;
        case CameraStandard::MetadataObjectType::HUMAN_BODY :
            mechObjectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_BODY);
            break;
        case CameraStandard::MetadataObjectType::HUMAN_HEAD :
            mechObjectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_HEAD);
            break;
        default:
            mechObjectType = static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_OTHER);
    }
}

void McCameraTrackingController::RegisterTrackingListener()
{
    HILOGI("start");
    if (pMechSession != nullptr) {
        HILOGE("MechSession has registered.");
        return;
    }
    int userId = INVALID_USER_ID;
    ErrCode err = AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (err != ERR_OK) {
        HILOGE("GetLocalAccountId passing param invalid or return error!, err : %{public}d", err);
    }
    HILOGI("Create MechSession. user id: %{public}s", GetAnonymUint32(static_cast<uint32_t>(userId)).c_str());
    sptr<CameraStandard::CameraManager> cameraManager = CameraStandard::CameraManager::GetInstance();
    if (cameraManager == nullptr) {
        HILOGE("CameraManager is nullptr.");
        return;
    }
    int createSessionResult = CameraStandard::CameraManager::GetInstance()->CreateMechSession(userId, &pMechSession);
    HILOGI("Camera session create result: %{public}s; code: %{public}d",
           createSessionResult == CameraStandard::CameraErrorCode::SUCCESS ? "success" : "failed",
           createSessionResult);
    if (createSessionResult == CameraStandard::CameraErrorCode::SUCCESS && pMechSession != nullptr) {
        HILOGI("Set Session Callback.");
        pMechSession->EnableMechDelivery(true);
        std::shared_ptr<MechSessionCallbackImpl> mechSessionCallback = std::make_shared<MechSessionCallbackImpl>();
        pMechSession->SetCallback(mechSessionCallback);
    }
    HILOGI("end");
}

void McCameraTrackingController::UnRegisterTrackingListener()
{
    HILOGI("start");
    if (pMechSession == nullptr) {
        return;
    }
    pMechSession->EnableMechDelivery(false);
    pMechSession->Release();
    pMechSession = nullptr;
    HILOGI("end");
}

void McCameraTrackingController::RegisterSensorListener()
{
    HILOGI("start");
    if (user.callback != nullptr) {
        return;
    }
    user.callback = McCameraTrackingController::SensorCallback;
    int32_t subscribeRet = SubscribeSensor(SENSOR_TYPE_ID_GRAVITY, &user);
    if (subscribeRet != 0) {
        HILOGE("SubscribeSensor failed: %{public}d", subscribeRet);
        user.callback = nullptr;
        return;
    }
    int32_t setBatchRet = SetBatch(SENSOR_TYPE_ID_GRAVITY, &user, POSTURE_INTERVAL, 0);
    if (setBatchRet != 0) {
        HILOGE("SetBatch failed: %{public}d", setBatchRet);
        UnsubscribeSensor(SENSOR_TYPE_ID_GRAVITY, &user);
        user.callback = nullptr;
        return;
    }
    int32_t activateRet = ActivateSensor(SENSOR_TYPE_ID_GRAVITY, &user);
    if (activateRet != 0) {
        HILOGE("ActivateSensor failed: %{public}d", activateRet);
        DeactivateSensor(SENSOR_TYPE_ID_GRAVITY, &user);
        UnsubscribeSensor(SENSOR_TYPE_ID_GRAVITY, &user);
        user.callback = nullptr;
        return;
    }
    HILOGI("end");
}

void McCameraTrackingController::UnRegisterSensorListener()
{
    HILOGI("start");
    if (user.callback == nullptr) {
        return;
    }
    int32_t activateRet = DeactivateSensor(SENSOR_TYPE_ID_GRAVITY, &user);
    HILOGI("UnRegisterSensorCallback, activateRet: %{public}d", activateRet);
    int32_t subscribeRet = UnsubscribeSensor(SENSOR_TYPE_ID_GRAVITY, &user);
    HILOGI("UnRegisterSensorCallback, subscribeRet: %{public}d", subscribeRet);
    user.callback = nullptr;
    HILOGI("end");
}

void McCameraTrackingController::AdjustROI(ROI &roi, CameraStandard::Rect &rect, CameraType cameraType,
    MobileRotation sensorRotation)
{
    if (cameraType == CameraType::FRONT) {
        if (sensorRotation == MobileRotation::UP || sensorRotation == MobileRotation::LEFT) {
            roi.x = NUM_1 - rect.topLeftX - roi.width / NUM_2;
            roi.y = NUM_1 - rect.topLeftY - roi.height / NUM_2;
        } else if (sensorRotation == MobileRotation::RIGHT || sensorRotation == MobileRotation::DOWN) {
            roi.x = rect.topLeftX + roi.width / NUM_2;
            roi.y = rect.topLeftY + roi.height / NUM_2;
        }
    } else if (cameraType == CameraType::BACK) {
        if (sensorRotation == MobileRotation::UP || sensorRotation == MobileRotation::LEFT) {
            roi.x = rect.topLeftX + roi.width / NUM_2;
            roi.y = rect.topLeftY + roi.height / NUM_2;
        } else if (sensorRotation == MobileRotation::RIGHT || sensorRotation == MobileRotation::DOWN) {
            roi.x = NUM_1 - rect.topLeftX - roi.width / NUM_2;
            roi.y = NUM_1 - rect.topLeftY - roi.height / NUM_2;
        }
    }
    HILOGD("Before the offset, roi.x: %{public}f; roi.y: %{public}f", roi.x, roi.y);
}

void McCameraTrackingController::SmoothOffsetValue(float &offset, const float &targetOffset)
{
    if (std::abs(targetOffset - offset) <= TRACKING_LOST_CHECK) {
        return;
    }
    if (targetOffset > offset) {
        offset += OFFSET_VALUE_BASE_1;
    } else if (targetOffset < offset) {
        offset -= OFFSET_VALUE_BASE_1;
    }
}

void McCameraTrackingController::UpdateStickState()
{
    if (isStick_) {
        return;
    }
    auto currentTime = std::chrono::steady_clock::now();
    auto timeDiff = std::chrono::duration_cast<std::chrono::milliseconds>(currentTime - lastStickTime_).count();
    if (timeDiff > TRACKING_STATE_TIME) {
        isStick_ = true;
    }
}

void McCameraTrackingController::ApplyRoiOffset(ROI &roi, CameraType cameraType, bool isFace, bool isBody)
{
    bool isVerticalRotation = sensorRotation_ == MobileRotation::UP || sensorRotation_ == MobileRotation::DOWN;
    bool isHorizontalRotation = sensorRotation_ == MobileRotation::LEFT || sensorRotation_ == MobileRotation::RIGHT;
    if (isStick_) {
        if (isVerticalRotation) {
            AddYOffset(roi, cameraType, vertical_, horizontal_, isFace, isBody);
            HILOGD("AddYOffset atfer ROI: %{public}s", roi.ToString().c_str());
        } else if (isHorizontalRotation) {
            AddXOffset(roi, cameraType, vertical_, horizontal_, isFace, isBody);
            HILOGD("AddXOffset atfer ROI: %{public}s", roi.ToString().c_str());
        }
    } else {
        if (isVerticalRotation) {
            AdjustYOffset(roi, cameraType, vertical_, horizontal_, isFace, isBody);
            HILOGD("AdjustYOffset atfer ROI: %{public}s", roi.ToString().c_str());
        } else if (isHorizontalRotation) {
            AdjustXOffset(roi, cameraType, vertical_, horizontal_, isFace, isBody);
            HILOGD("AdjustXOffset atfer ROI: %{public}s", roi.ToString().c_str());
        }
    }
}

void McCameraTrackingController::AdjustOffset(std::shared_ptr<TrackingFrameParams> &trackingParams,
    CameraType cameraType)
{
    HILOGD("AdjustOffset begin.");
    if (trackingParams == nullptr) {
        HILOGW("trackingParams is nullptr.");
        return;
    }
    SmoothOffsetValue(vertical_, targetVertical_);
    SmoothOffsetValue(horizontal_, targetHorizontal_);
    UpdateStickState();
    bool isFace = trackingParams->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_FACE);
    bool isBody = trackingParams->objectType == static_cast<uint8_t>(TrackingObjectType::MSG_OBJ_BODY);
    ApplyRoiOffset(trackingParams->roi, cameraType, isFace, isBody);
    setTrackingLimit(trackingParams->roi);
}

void McCameraTrackingController::setTrackingLimit(ROI &roi)
{
    roi.x = roi.x > 1.0f ? 1.0f : (roi.x < 0.0f ? 0.0f : roi.x);
    roi.y = roi.y > 1.0f ? 1.0f : (roi.y < 0.0f ? 0.0f : roi.y);
}
void McCameraTrackingController::AddYOffset(ROI &roi, CameraType cameraType,
    float &offsetX, float &offsetY, bool &isFace, bool &isBody)
{
    HILOGI("start offset before ROI: %{public}s", roi.ToString().c_str());
    float yOffset = offsetY;
    float xOffset = -offsetX;

    if (cameraType == CameraType::FRONT) {
        yOffset = -yOffset;
    }
    yOffset = yOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (yOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : yOffset);
    roi.y = roi.y + yOffset;

    if (isFace) {
        xOffset += FACE_OFFSET;
    }
    if (isBody) {
        xOffset -= BODY_OFFSET;
    }
    xOffset = xOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (xOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : xOffset);
    roi.x = roi.x + xOffset;
    HILOGI("start offset after ROI: %{public}s", roi.ToString().c_str());
}

void McCameraTrackingController::AddXOffset(ROI &roi, CameraType cameraType,
    float &offsetX, float &offsetY, bool &isFace, bool &isBody)
{
    HILOGI("start offset before ROI: %{public}s", roi.ToString().c_str());
    float yOffset = offsetX;
    float xOffset = -offsetY;

    if (isFace) {
        if (cameraType == CameraType::FRONT) {
            yOffset -= FACE_OFFSET;
        } else if (cameraType == CameraType::BACK) {
            yOffset += FACE_OFFSET;
        }
    }

    if (isBody) {
        if (cameraType == CameraType::FRONT) {
            yOffset += BODY_OFFSET;
        } else if (cameraType == CameraType::BACK) {
            yOffset -= BODY_OFFSET;
        }
    }

    yOffset = yOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (yOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : yOffset);
    roi.y = roi.y + yOffset;

    xOffset = xOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (xOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : xOffset);
    roi.x = roi.x + xOffset;
    HILOGI("start offset after ROI: %{public}s", roi.ToString().c_str());
}

void McCameraTrackingController::AdjustYOffset(ROI &roi, CameraType cameraType,
    float &offsetX, float &offsetY, bool &isFace, bool &isBody)
{
    HILOGI("start offset before ROI: %{public}s", roi.ToString().c_str());
    float yOffset = offsetY;
    float xOffset = -offsetX;

    float virtualCenterY = 0.0f;
    if (cameraType == CameraType::FRONT) {
        virtualCenterY = MIDDLE_VALUE_HORIZONTAL - yOffset;
    } else if (cameraType == CameraType::BACK) {
        virtualCenterY = MIDDLE_VALUE_HORIZONTAL + yOffset;
    }
    if (roi.y > virtualCenterY) {
        yOffset = (roi.y - virtualCenterY) / (UP_LIMIT - virtualCenterY) * (1 - MIDDLE_VALUE_HORIZONTAL);
    } else if (roi.y < virtualCenterY) {
        yOffset = (roi.y - virtualCenterY) / (virtualCenterY - DOWN_LIMIT) * (1 - MIDDLE_VALUE_HORIZONTAL);
    }
    yOffset = yOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (yOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : yOffset);
    roi.y = MIDDLE_VALUE_HORIZONTAL + yOffset;
    if (isFace) {
        xOffset += FACE_OFFSET;
    }
    if (isBody) {
        xOffset -= BODY_OFFSET;
    }
    xOffset = xOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (xOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : xOffset);
    roi.x = roi.x + xOffset;
    HILOGI("start offset after ROI: %{public}s", roi.ToString().c_str());
}

void McCameraTrackingController::AdjustXOffset(ROI &roi, CameraType cameraType,
    float &offsetX, float &offsetY, bool &isFace, bool &isBody)
{
    HILOGI("start offset before ROI: %{public}s", roi.ToString().c_str());
    float yOffset = offsetX;
    float xOffset = -offsetY;

    if (isFace) {
        if (cameraType == CameraType::FRONT) {
            yOffset -= FACE_OFFSET;
        } else if (cameraType == CameraType::BACK) {
            yOffset += FACE_OFFSET;
        }
    }
    if (isBody) {
        if (cameraType == CameraType::FRONT) {
            yOffset += BODY_OFFSET;
        } else if (cameraType == CameraType::BACK) {
            yOffset -= BODY_OFFSET;
        }
    }
    yOffset = yOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (yOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : yOffset);
    roi.y = roi.y + yOffset;

    float virtualCenterX = MIDDLE_VALUE_HORIZONTAL + xOffset;
    if (roi.x > virtualCenterX) {
        xOffset = (roi.x - virtualCenterX) / (UP_LIMIT - virtualCenterX) * (1 - MIDDLE_VALUE_HORIZONTAL);
    } else if (roi.x < virtualCenterX) {
        xOffset = (roi.x - virtualCenterX) / (virtualCenterX - DOWN_LIMIT) * (1 - MIDDLE_VALUE_HORIZONTAL);
    }
    xOffset = xOffset > UP_HORIZONTAL ? UP_HORIZONTAL : (xOffset < DOWN_HORIZONTAL ? DOWN_HORIZONTAL : xOffset);
    roi.x = MIDDLE_VALUE_HORIZONTAL + xOffset;
    HILOGI("start offset after ROI: %{public}s", roi.ToString().c_str());
}

void McCameraTrackingController::OnConnectChange()
{
    HILOGI("start.");
    if (currentCameraInfo_ != nullptr) {
        currentCameraInfo_->currentCameraTrackingLayout = CameraTrackingLayout::DEFAULT;
        HILOGI("currentCameraTrackingLayout: %{public}d", currentCameraInfo_->currentCameraTrackingLayout);
    }
    HILOGI("end.");
}

void McCameraTrackingController::ExecSearchTaskWithLimit(std::string &napiCmdId, uint32_t &tokenId,
    const bool &startFromNeg, const RotateDegreeLimit &limit)
{
    HILOGI("SEARCH_TARGET start. ");
    auto fun = [this, startFromNeg, limit, tokenId, napiCmdId]() mutable {
        if (currentCameraInfo_ == nullptr) {
            HILOGE("SEARCH_TARGET currentCameraInfo_ is nullptr.");
            MechBodyControllerService::GetInstance().SearchTargetEnd(tokenId, napiCmdId, 0);
            return;
        }
        currentCameraInfo_->searchingTarget.store(true, std::memory_order_relaxed);
        currentCameraInfo_->tokenId.store(tokenId, std::memory_order_relaxed);
        currentCameraInfo_->searchTargetNapiCmdId = napiCmdId;
        std::shared_ptr<RotateParam> rotateParam = std::make_shared<RotateParam>();
        rotateParam->isRelative = false;
        rotateParam->duration = ROTATE_TO_START_TIME_USED;
        rotateParam->degree.pitch = 0;
        rotateParam->degree.roll = 0;
        rotateParam->degree.yaw = startFromNeg ? limit.negMax.yaw : limit.posMax.yaw;

        std::string taskId = SEARCH_TARGET_TASK_NAME;
        {
            std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
            std::map<int32_t, std::shared_ptr<MotionManager>> motionManagers =
                    MechBodyControllerService::GetInstance().motionManagers_;
            for (const auto &item: motionManagers) {
                int32_t mechId = item.first;
                std::shared_ptr<MotionManager> motionManager = item.second;
                if (motionManager == nullptr) {
                    HILOGE("motionManager not exist. mechId: %{public}d;", mechId);
                    continue;
                }
                int32_t result = motionManager->Rotate(rotateParam, tokenId, taskId);
                HILOGI("mech id: %{public}d result code: %{public}d", mechId, result);
            }
        }
        std::unique_lock<std::mutex> lock(searchTargetMutex_);
        searchTargetCv_.wait_for(lock, std::chrono::seconds(SEARCH_TARGET_ROTATE_TO_START_WAIT_TME),
            [this]() mutable {
                return currentCameraInfo_ != nullptr &&
                    currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed) > 0;
            });

        eventHandler_->PostTask([this, napiCmdId, taskId, tokenId, startFromNeg]() mutable {
            int32_t searchTimes = 0;
            ExecSearchTask(napiCmdId, tokenId, startFromNeg, searchTimes);
            }, SEARCH_TARGET_TASK_NAME);
    };

    if (eventHandler_ != nullptr) {
        HILOGE("SEARCH_TARGET Post ExecSearchTaskWithLimit");
        eventHandler_->RemoveTask(SEARCH_TARGET_TASK_NAME);
        eventHandler_->PostTask(fun, SEARCH_TARGET_TASK_NAME);
    }
}

void McCameraTrackingController::ExecSearchTask(std::string &napiCmdId, uint32_t &tokenId, const bool &startFromNeg,
    int32_t &searchTimes)
{
    HILOGI("SEARCH_TARGET start.");
    if (eventHandler_ != nullptr) {
        eventHandler_->RemoveTask(SEARCH_TARGET_TASK_NAME);
    }
    if (currentCameraInfo_ == nullptr) {
        HILOGE("SEARCH_TARGET currentCameraInfo_ is nullptr.");
        MechBodyControllerService::GetInstance().SearchTargetEnd(tokenId, napiCmdId, 0);
        return;
    }
    std::string taskId = SEARCH_TARGET_TASK_NAME;
    HILOGI("SEARCH_TARGET current camera info: %{public}s", currentCameraInfo_->ToString().c_str());
    if (currentCameraInfo_->trackingTargetNum.load(std::memory_order_relaxed) == 0 &&
        searchTimes < SEARCH_TARGET_ROTATE_TIMES) {
        currentCameraInfo_->searchingTarget = true;
        currentCameraInfo_->tokenId.store(tokenId, std::memory_order_relaxed);
        currentCameraInfo_->searchTargetNapiCmdId = napiCmdId;
        std::shared_ptr<RotateBySpeedParam> rotateSpeedParam = std::make_shared<RotateBySpeedParam>();
        rotateSpeedParam->duration = SEARCH_TARGET_TASK_DURATION;
        rotateSpeedParam->speed.yawSpeed = startFromNeg ? SEARCH_TARGET_ROTATE_SPEED : -SEARCH_TARGET_ROTATE_SPEED;
        rotateSpeedParam->speed.rollSpeed = 0;
        rotateSpeedParam->speed.pitchSpeed = 0;
        std::lock_guard<std::mutex> lock(MechBodyControllerService::GetInstance().motionManagersMutex);
        std::map<int32_t, std::shared_ptr<MotionManager>> motionManagers =
                MechBodyControllerService::GetInstance().motionManagers_;
        for (const auto &item: motionManagers) {
            int32_t mechId = item.first;
            std::shared_ptr<MotionManager> motionManager = item.second;
            if (motionManager == nullptr) {
                HILOGE("motionManager not exist. mechId: %{public}d;", mechId);
                continue;
            }
            int32_t result = motionManager->RotateBySpeed(rotateSpeedParam, tokenId, taskId);
            HILOGI("mech id: %{public}d result code: %{public}d", mechId, result);
        }
        searchTimes++;
        eventHandler_->PostTask([this, napiCmdId, tokenId, startFromNeg, searchTimes]() mutable {
            ExecSearchTask(napiCmdId, tokenId, startFromNeg, searchTimes);
            }, SEARCH_TARGET_TASK_NAME, SEARCH_TARGET_TASK_INTERVAL);
        return;
    }
    SearchTargetStop();
    HILOGE("SEARCH_TARGET end.");
}

void MechSessionCallbackImpl::OnFocusTrackingInfo(CameraStandard::FocusTrackingMetaInfo info)
{
    McCameraTrackingController::GetInstance().OnFocusTracking(info);
}

void MechSessionCallbackImpl::OnCaptureSessionConfiged(CameraStandard::CaptureSessionInfo captureSessionInfo)
{
    McCameraTrackingController::GetInstance().OnCaptureSessionConfiged(captureSessionInfo);
}

void MechSessionCallbackImpl::OnZoomInfoChange(int sessionid, CameraStandard::ZoomInfo zoomInfo)
{
    McCameraTrackingController::GetInstance().OnZoomInfoChange(sessionid, zoomInfo);
}

void MechSessionCallbackImpl::OnSessionStatusChange(int32_t sessionid, bool status)
{
    McCameraTrackingController::GetInstance().OnSessionStatusChange(sessionid, status);
}

void MechSessionCallbackImpl::OnMetadataInfo(const std::shared_ptr<OHOS::Camera::CameraMetadata>& result)
{
    McCameraTrackingController::GetInstance().OnMetadataInfo(result);
}
} // namespace MechBodyController
} // namespace OHOS
