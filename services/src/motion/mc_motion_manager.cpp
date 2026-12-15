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

#include "mc_motion_manager.h"

#include <algorithm>
#include <cinttypes>
#include <cstdint>
#include <stdexcept>
#include <iostream>
#include <cmath>
#include <unordered_set>

#include "mechbody_controller_log.h"
#include "mc_subscription_center.h"
#include "mechbody_controller_service.h"
#include "mc_camera_tracking_controller.h"
#include "mc_connect_manager.h"
#include "ble_send_manager.h"
#include "mechbody_controller_utils.h"
#include "hisysevent_utils.h"
#include "mc_set_mech_motion_control_cmd.h"
#include "mc_normal_set_mech_motion_control_cmd.h"
#include "app_scheduler.h"
#include "parameters.h"

uint32_t g_capabilityInfo[MAX_CAPABILITY_BIT_NUM] = {0};
std::atomic<uint64_t> g_stickLastTime{0};

namespace OHOS {
namespace MechBodyController {
namespace {
const std::string TAG = "MotionManager";
const std::string EVENT_THREAD_NAME = "MotionManager_EventHandler";
constexpr float DEGREE_CIRCLED_MAX = 6.28;
constexpr float DEGREE_CIRCLED_MIN = -6.28;
constexpr float DEFAULT_DURATION = 500;
static constexpr int32_t TRANS_TIME = 1000;
constexpr int32_t WHEEL_FILTER_COUNT = 2;
constexpr int32_t WHEEL_CORRECT_COUNT = 3;
constexpr float WHEEL_ZOOM_THRESHOLD = 10.0f;
constexpr int32_t WHEEL_ZOOM_01X_EVENT_NUM = 1;
constexpr int32_t WHEEL_ZOOM_1X_EVENT_NUM = 10;
constexpr float YAW_DISCREPANCY = 0.1f;
constexpr float MILLISECONDS_TO_SECONDS = 1000.0f;
constexpr float NO_LIMIT_MAX = 3.1415927f;
constexpr float NO_LIMIT_MIN = -3.1415926f;
constexpr int TASK_COMPLETED = 2;
constexpr int32_t RESPONSE_TIMEOUT = 300000;
constexpr int32_t EVENT_HANDLER_INIT_TIMEOUT_SECONDS = 3;
constexpr float CENTER_ANGLE_TOLERANCE = 0.05f;
constexpr int32_t CENTER_MONITOR_INTERVAL = 200;
constexpr int32_t CENTER_MAX_WAIT_INTERVAL = 15000;
constexpr float YAW_OFFSET = 0.2f;
constexpr int32_t CMD_SEND_INTERVAL = 100;
constexpr int32_t TRACKING_CHECKER_INTERVAL = 100;
constexpr int32_t CM_TO_MM_CONVERSION = 10;
constexpr int32_t SEC_TO_MS_CONVERSION = 1000;
static constexpr const char* AILIFESVC_BUNDLE_NAME = "com.example.hmos.ailifesvc";
static constexpr const char* CELIA_BUNDLE_NAME = "com.example.hmos.vassistant";
static constexpr const char* DEVICE_CONNECT_ABILITY_NAME = "OneHopDeviceAbility";
static constexpr const char* FIRST_CONNECT_BUNDLE_NAME = "com.ohos.mechbodyui";
static constexpr const char* FIRST_CONNECT_ABILITY_NAME = "MechFirstConnectAbility";
constexpr int32_t ABILITY_STATE_FOREGROUND = 2;
constexpr int32_t ABILITY_STATE_BACKGROUND = 4;
constexpr int32_t DO_ACTION_TIME_USED = 500; // ms
constexpr uint8_t MECH_LOCATION_REPORT_INTERVAL = 10;
constexpr int32_t PORECAST_MS_TO_S = 1000;
constexpr size_t MAX_DFX_APP_NUM = 5;
constexpr int32_t APP_STATE_FOREGROUND = 2;
constexpr int32_t APP_STATE_BACKGROUND = 4;
constexpr int32_t APP_STATE_TERMINATED = 5;
constexpr int32_t CMD_WORD_NUM = 4;
constexpr int32_t STICK_MIN_REPORT_TIME = 100;
static constexpr const char* SCENEBOARD_BUNDLE_NAME = "com.ohos.sceneboard";
constexpr uint8_t MECHANIC_SUCCESS = 0;
constexpr uint8_t MECHANIC_PARA_ERROR = 1;
constexpr uint8_t MECHANIC_EXE_ERROR = 2;
constexpr uint8_t MECHANIC_LIMITED = 3;
constexpr uint8_t MECHANIC_EXE_TIMEOUT = 4;
constexpr uint8_t MECHANIC_EXE_INTERRUPTED = 5;
constexpr uint8_t MECHANIC_ERR_CLIFF = 6;
constexpr uint8_t MECHANIC_ERR_OBSTACLE = 7;
constexpr uint8_t MECHANIC_OTHER_ERR = 100;

const std::map<CameraKeyEvent, int32_t> MAP_KEY_EVENT_VALUE = {
    {CameraKeyEvent::START_FILMING, MMI::KeyEvent::KEYCODE_VOLUME_UP},
    {CameraKeyEvent::SWITCH_CAMERA, MMI::KeyEvent::KEYCODE_VIDEO_NEXT},
    {CameraKeyEvent::ZOOM_IN, MMI::KeyEvent::KEYCODE_ZOOMIN},
    {CameraKeyEvent::ZOOM_OUT, MMI::KeyEvent::KEYCODE_ZOOMOUT},
    {CameraKeyEvent::SWITCH_PHOTO_FILM, MMI::KeyEvent::KEYCODE_VCR2},
    {CameraKeyEvent::DIRECTION_UP, MMI::KeyEvent::KEYCODE_DPAD_UP},
    {CameraKeyEvent::DIRECTION_DOWN, MMI::KeyEvent::KEYCODE_DPAD_DOWN},
    {CameraKeyEvent::DIRECTION_LEFT, MMI::KeyEvent::KEYCODE_DPAD_LEFT},
    {CameraKeyEvent::DIRECTION_RIGHT, MMI::KeyEvent::KEYCODE_DPAD_RIGHT},
    {CameraKeyEvent::DIRECTION_CONFIRM, MMI::KeyEvent::KEYCODE_DPAD_CENTER}
};

std::map<SpeedGear, int16_t> DISTANCE_SPEED_MAP = {
    {SpeedGear::LOW_SPEED, 20},
    {SpeedGear::MIDDLE_SPEED, 50},
    {SpeedGear::HIGH_SPEED, 80},
};

std::map<SpeedGear, float> ANGLE_SPEED_MAP = {
    {SpeedGear::LOW_SPEED, 20.0},
    {SpeedGear::MIDDLE_SPEED, 50.0},
    {SpeedGear::HIGH_SPEED, 80.0},
};

constexpr float ANGLE_SPEED_DEFAULT = 50.0;

const std::vector<RotateParam> NOD_ACTIONS = {
    {{0.0f, 0.0f, -0.02f}, 100, false},
    {{0.0f, 0.0f, 0.2f}, 600, false},
    {{0.0f, 0.0f, 0.0f}, 500, false}
};

const std::vector<RotateParam> NOD_TWICE_ACTIONS = {
    {{0.0f, 0.0f, -0.02f}, 100, false},
    {{0.0f, 0.0f, 0.2f}, 600, false},
    {{0.0f, 0.0f, -0.02f}, 700, false},
    {{0.0f, 0.0f, 0.2f}, 600, false},
    {{0.0f, 0.0f, 0.0f}, 500, false}
};

const std::vector<RotateParam> HEAD_SHAKE_TWICE_ACTIONS = {
    {{-1.04f, 0.0f, 0.0f}, 400, false},
    {{1.04f, 0.0f, 0.0f}, 800, false},
    {{-1.04f, 0.0f, 0.0f}, 800, false},
    {{1.04f, 0.0f, 0.0f}, 800, false},
    {{0.0f, 0.0f, 0.0f}, 400, false}
};
}

ExecResult MotionManager::MapDeviceErrorCodeToExecResult(uint16_t cmdType, uint8_t deviceErrorCode)
{
    DfxGetSendCmdInfo(cmdType, deviceErrorCode);
    switch (deviceErrorCode) {
        case MECHANIC_SUCCESS:
            return ExecResult::COMPLETED;
        case MECHANIC_PARA_ERROR:
            return ExecResult::SYSTEM_ERROR;
        case MECHANIC_EXE_ERROR:
            return ExecResult::SYSTEM_ERROR;
        case MECHANIC_LIMITED:
            return ExecResult::LIMITED;
        case MECHANIC_EXE_TIMEOUT:
            return ExecResult::TIMEOUT;
        case MECHANIC_EXE_INTERRUPTED:
            return ExecResult::INTERRUPTED;
        case MECHANIC_ERR_CLIFF:
            return ExecResult::TERMINATE_CLIFF;
        case MECHANIC_ERR_OBSTACLE:
            return ExecResult::TERMINATE_OBSTACLE;
        case MECHANIC_OTHER_ERR:
            return ExecResult::SYSTEM_ERROR;
        default:
            return ExecResult::SYSTEM_ERROR;
    }
}

template<typename T>
T GetFinalSpeed(bool isFuShu, T speed)
{
    if (isFuShu) {
        return -speed;
    } else {
        return speed;
    }
}

static uint16_t SafeMsToUint16(uint64_t ms)
{
    return static_cast<uint16_t>(std::min<uint64_t>(ms, UINT16_MAX));
}

static uint64_t DistanceToMs(int32_t distanceCm, int16_t speedCmPerSec)
{
    if (speedCmPerSec <= 0) {
        return 0;
    }
    return static_cast<uint64_t>(std::abs(distanceCm)) * CM_TO_MM_CONVERSION * SEC_TO_MS_CONVERSION / speedCmPerSec;
}

bool CheckRotatePointParam(EulerAngles rotateDegree)
{
    if (!std::isfinite(rotateDegree.yaw) || !std::isfinite(rotateDegree.roll) ||
        !std::isfinite(rotateDegree.pitch)) {
        HILOGE("Rotation degree contains non-finite value. yaw: %{public}f, roll: %{public}f, pitch: %{public}f.",
            rotateDegree.yaw, rotateDegree.roll, rotateDegree.pitch);
        return false;
    }
    if (rotateDegree.yaw > DEGREE_CIRCLED_MAX || rotateDegree.yaw < DEGREE_CIRCLED_MIN) {
        HILOGE("The 'yaw' value is out of the specified range. %{public}f.", rotateDegree.yaw);
        return false;
    } else if (rotateDegree.roll > DEGREE_CIRCLED_MAX || rotateDegree.roll < DEGREE_CIRCLED_MIN) {
        HILOGE("The 'roll' value is out of the specified range. %{public}f.", rotateDegree.roll);
        return false;
    } else if (rotateDegree.pitch > DEGREE_CIRCLED_MAX || rotateDegree.pitch < DEGREE_CIRCLED_MIN) {
        HILOGE("The 'pitch' value is out of the specified range. %{public}f.", rotateDegree.pitch);
        return false;
    }
    return true;
}

RotationAxesStatus MotionManager::ParseLimitStatus(uint8_t limitStatus)
{
    auto parseLimit = [](uint8_t val) {
        if (val == AXIS_LIMIT_POS_VALUE) {
            return RotationAxisLimited::POS_LIMITED;
        } else if (val == AXIS_LIMIT_NEG_VALUE) {
            return RotationAxisLimited::NEG_LIMITED;
        }
        return RotationAxisLimited::NOT_LIMITED;
    };
    RotationAxesStatus status;
    status.yawLimited = parseLimit((limitStatus >> BIT_OFFSET_0) & BIT_3);
    status.rollLimited = parseLimit((limitStatus >> BIT_OFFSET_2) & BIT_3);
    status.pitchLimited = parseLimit((limitStatus >> BIT_OFFSET_4) & BIT_3);
    return status;
}

void MotionManager::MechAttitudeNotify(const std::shared_ptr<CommonRegisterMechPositionInfoCmd> &cmd)
{
    HILOGD("Received gimbal attitude change event.");
    CHECK_POINTER_RETURN(cmd, "cmd");
    EulerAngles position = cmd->GetPosition();
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        if (deviceStatus_->eulerAngles != position) {
            HILOGI("New position: %{public}s", position.ToString().c_str());
            deviceStatus_->eulerAngles = position;
        }
    }
    if (protocolVer_ >= 0x02) {
        RotationAxesStatus limitInfo = ParseLimitStatus(
            static_cast<NormalRegisterMechPositionInfoCmd*>(cmd.get())->GetLimitStatus());
        HILOGI("limit info: %{public}s", limitInfo.ToString().c_str());
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        if (limitInfo.IsChange(deviceStatus_->rotationAxesStatus)) {
            deviceStatus_->rotationAxesStatus.yawLimited = limitInfo.yawLimited;
            deviceStatus_->rotationAxesStatus.rollLimited = limitInfo.rollLimited;
            deviceStatus_->rotationAxesStatus.pitchLimited = limitInfo.pitchLimited;
            MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_,
                deviceStatus_->rotationAxesStatus);
        }
    }
    HILOGD("notify end");
}

void MotionManager::MMIKeyEvent(CameraKeyEvent eventType)
{
    HILOGI("event: %{public}d.", eventType);
    auto it = MAP_KEY_EVENT_VALUE.find(eventType);
    if (it == MAP_KEY_EVENT_VALUE.end()) {
        HILOGW("The camera key event not found.");
        return;
    }
    int32_t keyCode = it->second;
    auto keyDown = CreateKeyEvent(keyCode, MMI::KeyEvent::KEY_ACTION_DOWN);
    auto keyUp = CreateKeyEvent(keyCode, MMI::KeyEvent::KEY_ACTION_UP);
    if (keyDown == nullptr || keyUp == nullptr) {
        HILOGW("Failed to create back key event");
        return;
    }
    MMI::InputManager::GetInstance()->SimulateInputEvent(keyDown);
    MMI::InputManager::GetInstance()->SimulateInputEvent(keyUp);
}

std::shared_ptr<MMI::KeyEvent> MotionManager::CreateKeyEvent(int32_t keyCode, int32_t keyAction)
{
    std::shared_ptr<MMI::KeyEvent> keyEvent = MMI::KeyEvent::Create();
    if (keyEvent == nullptr) {
        HILOGE("Failed to create key event.");
        return nullptr;
    }
    MMI::KeyEvent::KeyItem keyItem;
    keyItem.SetKeyCode(keyCode);
    keyItem.SetPressed(keyAction == MMI::KeyEvent::KEY_ACTION_DOWN);
    keyItem.SetDownTime(GetSysClockTime());
    keyEvent->SetKeyCode(keyCode);
    keyEvent->SetKeyAction(keyAction);
    keyEvent->AddPressedKeyItems(keyItem);
    return keyEvent;
}

int64_t MotionManager::GetSysClockTime()
{
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (ts.tv_sec * TRANS_TIME * TRANS_TIME) + (ts.tv_nsec / TRANS_TIME);
}

void MotionManager::MechkitDfxGetStick(int16_t stickX, int16_t stickY)
{
    if (stickX != 0 || stickY != 0) {
        std::lock_guard<std::mutex> lock(controlInfoMutex_);
        controlInfo_.stickNum++;
    }
}

bool MotionManager::MechJudgeCeliaFront()
{
    auto appManager = GetAppManagerInstance();
    if (appManager == nullptr) {
        HILOGE("appManager is null, cannot check foreground app");
        return false;
    }

    std::vector<AppExecFwk::AppStateData> foregroundApps;
    int32_t ret = appManager->GetForegroundApplications(foregroundApps);
    if (ret != 0) {
        HILOGE("Failed to get foreground applications, ret: %{public}d", ret);
        return false;
    }

    for (const auto &foregroundApp : foregroundApps) {
        if (!foregroundApp.bundleName.empty() && foregroundApp.bundleName == CELIA_BUNDLE_NAME) {
            HILOGI("Celia is on front.");
            return true;
        }
    }
    HILOGI("Celia is not on front.");
    return false;
}

void MotionManager::MechButtonEventNotify(const std::shared_ptr<CommonRegisterMechKeyEventCmd> &cmd)
{
    CHECK_POINTER_RETURN(cmd, "cmd");
    CameraKeyEvent eventType = cmd->GetEvent();
    HILOGI("Received gimbal key press event. eventNo: %{public}d.", eventType);
    std::shared_ptr<MMI::KeyEvent> event = MMI::KeyEvent::Create();
    CHECK_POINTER_RETURN(cmd, "KeyEvent");

    static const std::unordered_set<CameraKeyEvent> validEvents = {
        CameraKeyEvent::START_FILMING,
        CameraKeyEvent::SWITCH_CAMERA,
        CameraKeyEvent::ZOOM_IN,
        CameraKeyEvent::ZOOM_OUT,
        CameraKeyEvent::SWITCH_PHOTO_FILM,
        CameraKeyEvent::DIRECTION_UP,
        CameraKeyEvent::DIRECTION_DOWN,
        CameraKeyEvent::DIRECTION_LEFT,
        CameraKeyEvent::DIRECTION_RIGHT,
        CameraKeyEvent::DIRECTION_CONFIRM
    };

    if (validEvents.find(eventType) != validEvents.end()) {
        HILOGI("ButtonEvent %{public}d.", static_cast<int32_t>(eventType));
        if (eventType >= CameraKeyEvent::DIRECTION_UP && eventType <= CameraKeyEvent::DIRECTION_CONFIRM) {
            if (MechJudgeCeliaFront()) {
                MMIKeyEvent(eventType);
            }
        } else {
            MMIKeyEvent(eventType);
        }
    } else {
        HILOGW("ButtonEvent undefined action");
    }

    McCameraTrackingController::GetInstance().SetStickOffset(cmd->GetStickX(), cmd->GetStickY());
    uint64_t curTime = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()).time_since_epoch().count());
    uint64_t lastTime = g_stickLastTime.load(std::memory_order_relaxed);
    if (lastTime == 0) {
        g_stickLastTime.store(curTime, std::memory_order_relaxed);
        MechkitDfxGetStick(cmd->GetStickX(), cmd->GetStickY());
    } else {
        if (curTime > lastTime && curTime - lastTime < STICK_MIN_REPORT_TIME) {
            MechkitDfxGetStick(cmd->GetStickX(), cmd->GetStickY());
        } else {
            g_stickLastTime.store(curTime, std::memory_order_relaxed);
        }
    }
}

RotationAxesStatus MotionManager::GetEnabledStatusFromMechMode(MechMode mode)
{
    RotationAxesStatus status{};
    // roll is not enable now, it will be available in the future
    switch (mode) {
        case MechMode::FOLLOW:
        case MechMode::FPV:
        case MechMode::ROLL:
            status.yawEnabled = true;
            status.rollEnabled = false;
            status.pitchEnabled = true;
            break;
        case MechMode::PITCH_FREE:
            status.yawEnabled = true;
            status.rollEnabled = false;
            status.pitchEnabled = false;
            break;
        case MechMode::FREE:
            status.yawEnabled = false;
            status.rollEnabled = false;
            status.pitchEnabled = false;
            break;
        default:
            break;
    }
    return status;
}

void MotionManager::MechParamNotify(const std::shared_ptr<CommonRegisterMechStateInfoCmd> &cmd)
{
    HILOGD("Received gimbal param change event.");
    CHECK_POINTER_RETURN(cmd, "cmd");
    MechStateInfo info = cmd->GetInfo();
    RotationAxesStatus status = GetEnabledStatusFromMechMode(info.mechMode);
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        if (deviceStatus_->stateInfo == info) {
            return;
        }
        HILOGI("mech info change, isPhoneOn %{public}d", info.isPhoneOn);
        deviceStatus_->stateInfo = info;
        if (MechConnectManager::GetInstance().GetMechState(mechId_) !=
            static_cast<AttachmentStateMap>(info.isPhoneOn)) {
            HandleMechPlacementChange(info.isPhoneOn);
        }
        status.yawLimited = deviceStatus_->rotationAxesStatus.yawLimited;
        status.rollLimited = deviceStatus_->rotationAxesStatus.rollLimited;
        status.pitchLimited = deviceStatus_->rotationAxesStatus.pitchLimited;
        if (deviceStatus_->rotationAxesStatus == status) {
            return;
        }
        deviceStatus_->rotationAxesStatus = status;
    }
    HILOGI("notify");
    MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_, status);
}


void MotionManager::MechGenericEventNotify(const std::shared_ptr<NormalRegisterMechGenericEventCmd>& cmd)
{
    HILOGI("Received generic param change event, mechId: %{public}d", mechId_);
    CHECK_POINTER_RETURN(cmd, "cmd");
    if (cmd->GetLowPower() == BIT_1) {
        MechBodyControllerService::GetInstance().NotifyMechEvent(mechId_, MechEventType::LOW_POWER);
        HILOGI("notify low battery event");
    }
    uint8_t isCharging = cmd->GetIsCharging();
    HILOGI("power event isCharging: %{public}u, lowPower: %{public}u", isCharging, cmd->GetLowPower());
    auto *batteryManager = BleSendManager::GetInstance().GetBatteryManager();
    if (batteryManager != nullptr) {
        batteryManager->SetIsCharging(isCharging == 1);
    }
    DeviceStateInfo info = cmd->GetParams();
    RotationAxesStatus status{};
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        if (info.attached != static_cast<uint8_t>(-1)) {
            HILOGI("mech info change, isPhoneOn %{public}d", info.attached);
            deviceStatus_->stateInfo.isPhoneOn = info.attached;
            if (MechConnectManager::GetInstance().GetMechState(mechId_) !=
                static_cast<AttachmentStateMap>(info.attached)) {
                HandleMechPlacementChange(info.attached);
            }
        }
        if (info.yawDisable == static_cast<uint8_t>(-1)) {
            return;
        }
        status.yawEnabled = !bool(info.yawDisable);
        status.rollEnabled = !bool(info.rollDisable);
        status.pitchEnabled = !bool(info.pitchDisable);
        status.yawLimited = deviceStatus_->rotationAxesStatus.yawLimited;
        status.rollLimited = deviceStatus_->rotationAxesStatus.rollLimited;
        status.pitchLimited = deviceStatus_->rotationAxesStatus.pitchLimited;
        if (deviceStatus_->rotationAxesStatus == status) {
            return;
        }
        deviceStatus_->rotationAxesStatus = status;
    }
    HILOGI("notify");
    MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_, status);
}

void MotionManager::MechCliffInfoNotify(const std::shared_ptr<RegisterMechCliffInfoCmd>& cmd)
{
    HILOGI("notify");
    MechBodyControllerService::GetInstance().NotifyMechEvent(mechId_, MechEventType::REACH_CLIFF);
    {
        std::lock_guard<std::mutex> lock(controlInfoMutex_);
        controlInfo_.cliffNumber = cmd->GetCliffNums();
    }
    HILOGI("notify end");
}

void MotionManager::MechObstacleInfoNotify(const std::shared_ptr<RegisterMechObstacleInfoCmd>& cmd)
{
    HILOGI("notify");
    MechBodyControllerService::GetInstance().NotifyMechEvent(mechId_, MechEventType::REACH_OBSTACLE);
    {
        std::lock_guard<std::mutex> lock(controlInfoMutex_);
        controlInfo_.obstacleNumber = cmd->GetObstacleNums();
    }
    HILOGI("notify end");
}

void MotionManager::HandleMechPlacementChange(bool isPhoneOn)
{
    HILOGI("start, isPhoneOn = %{public}d.", isPhoneOn);
    if (!isPhoneOn) {
        HandlePhoneOff(isPhoneOn);
    } else {
        HandlePhoneOn(isPhoneOn);
    }
    HILOGI("end.");
}

void MotionManager::HandlePhoneOff(bool isPhoneOn)
{
    NotificationUtils::CancelNotification(NotificationType::NOTIFICATION_TYPE_CONNECTED_CAPSULE);

    auto hidCmd = factory.CreateSetMechHidPreemptiveCmd(true);
    CHECK_POINTER_RETURN(hidCmd, "hidCmd is empty.");

    auto callback = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()), hidCmd, isPhoneOn]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        uint8_t result = hidCmd->GetResult();
        sharedThis->DfxGetSendCmdInfo(hidCmd->GetCmdType(), result);
        HILOGI("SetMechHidPreemptiveCmd result: %{public}u.", result);
        MechConnectManager::GetInstance().NotifyMechState(sharedThis->mechId_, isPhoneOn);
    };
    hidCmd->SetResponseCallback(callback);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_ is null.");
    sendAdapter_->SendCommand(hidCmd);
    MechBodyControllerService::GetInstance().NotifyMechEvent(mechId_, MechEventType::DEVICE_UNADSORBED);
    MechConnectManager::GetInstance().NotifyMechState(mechId_, isPhoneOn);
}

void MotionManager::HandlePhoneOn(bool isPhoneOn)
{
    std::string isTrackingEnabled = OHOS::system::GetParameter(PARAM_TRACKING_ENABLED, "0");
    NotificationUtils::isTrackingEnabled_ = isTrackingEnabled == "1";
    NotificationUtils::mechType_ = static_cast<MechType>(deviceBaseInfo_.devType);
    NotificationUtils::SendNotification(NotificationType::NOTIFICATION_TYPE_CONNECTED_CAPSULE);

    MechBodyControllerService::GetInstance().NotifyMechEvent(mechId_, MechEventType::DEVICE_ADSORBED);
    MechConnectManager::GetInstance().NotifyMechState(mechId_, isPhoneOn);

    if (deviceBaseInfo_.devType == static_cast<uint8_t>(MechType::WHEEL_BASE)) {
        // For wheel base device with first connect, send tracking enable command when phone is attached
        if (isFirstConnectWheelBase_) {
            HILOGI("Wheel base device first connect is attached, sending tracking enable command.");
            auto tkCmd = factory.CreateSetMechCameraTrackingEnableCmd(MechTrackingStatus::MECH_TK_ENABLE_NO_TARGET);
            auto tkCallback = [this, tkCmd]() {
                deviceStatus_->trackingStatus = MechTrackingStatus::MECH_TK_ENABLE_NO_TARGET;
            };
            tkCmd->SetResponseCallback(tkCallback);
            CHECK_POINTER_RETURN(tkCmd, "tkCmd is empty.");
            sendAdapter_->SendCommand(tkCmd);
            isFirstConnectWheelBase_ = false;
        }
    }
    int32_t ret = StartFirstConnectWindow();
    if (ret != ERR_OK) {
        ConnectAbility();
    }
}

void MotionManager::ProcessPhoneOffForegroundCheck()
{
    auto appManager = GetAppManagerInstance();
    if (appManager == nullptr) {
        HILOGE("appManager is null, cannot check foreground app");
        return;
    }

    std::vector<AppExecFwk::AppStateData> foregroundApps;
    int32_t ret = appManager->GetForegroundApplications(foregroundApps);
    if (ret != 0) {
        HILOGE("Failed to get foreground applications, ret: %{public}d", ret);
        return;
    }
}

void MotionManager::ProcessPhoneOnForegroundCheck()
{
    auto appManager = GetAppManagerInstance();
    if (appManager == nullptr) {
        HILOGE("appManager is null, cannot check desktop scene");
        return;
    }

    std::vector<AppExecFwk::AppStateData> foregroundApps;
    int32_t ret = appManager->GetForegroundApplications(foregroundApps);
    if (ret != 0) {
        HILOGE("Failed to get foreground applications, ret: %{public}d", ret);
        return;
    }

    if (IsDesktopScene(foregroundApps)) {
        HILOGI("Desktop scene detected, start AI dispatch service directly");
        ConnectAbility();
    } else {
        HILOGI("Non-desktop scene, send notification to start AI dispatch service");
    }
}

sptr<AppExecFwk::IAppMgr> MotionManager::GetAppManagerInstance()
{
    auto samgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (samgr == nullptr) {
        HILOGE("Failed to get samgr");
        return nullptr;
    }
    sptr<IRemoteObject> object = samgr->GetSystemAbility(APP_MGR_SERVICE_ID);
    return iface_cast<AppExecFwk::IAppMgr>(object);
}

bool MotionManager::IsAiDispatchServiceInForeground(const std::vector<AppExecFwk::AppStateData> &list)
{
    static constexpr const char* AI_DISPATCH_SERVICE_BUNDLE = "com.example.hmos.aibase";
    for (const AppExecFwk::AppStateData &appStateData : list) {
        if (AppExecFwk::AppStateData::IsUIExtension(appStateData.extensionType)) {
            continue;
        }
        if (appStateData.bundleName == AI_DISPATCH_SERVICE_BUNDLE && appStateData.isFocused) {
            HILOGI("AI dispatch service found in foreground and focused, bundleName: %{public}s,"
                "state: %{public}d, pid: %{public}d",
                appStateData.bundleName.c_str(), appStateData.state, appStateData.pid);
            return true;
        }
    }
    return false;
}

bool MotionManager::IsDesktopScene(const std::vector<AppExecFwk::AppStateData> &list)
{
    HILOGI("start");
    bool hasNonUIExtensionFocus = false;
    bool hasSceneboardFocus = false;

    for (const AppExecFwk::AppStateData &appStateData : list) {
        if (appStateData.isFocused) {
            if (appStateData.bundleName == SCENEBOARD_BUNDLE_NAME) {
                hasSceneboardFocus = true;
            } else if (!AppExecFwk::AppStateData::IsUIExtension(appStateData.extensionType)) {
                hasNonUIExtensionFocus = true;
                HILOGI("Not desktop scene, focused on non-UIExtension app: %{public}s",
                    appStateData.bundleName.c_str());
            }
        }
    }
    if (hasNonUIExtensionFocus) {
        return false;
    }
    if (hasSceneboardFocus) {
        HILOGI("Is desktop scene, desktop is focused");
        return true;
    }
    for (const AppExecFwk::AppStateData &appStateData : list) {
        if (!AppExecFwk::AppStateData::IsUIExtension(appStateData.extensionType) &&
            appStateData.bundleName != SCENEBOARD_BUNDLE_NAME) {
            HILOGI("Not desktop scene, found non-UIExtension app: %{public}s", appStateData.bundleName.c_str());
            return false;
        }
    }

    HILOGI("Is desktop scene (only UIExtensions or sceneboard in foreground)");
    return true;
}

void MotionManager::RegisterAbilityStateChangeListener()
{
    auto appManager = GetAppManagerInstance();
    if (appManager == nullptr) {
        HILOGE("appManager is null, cannot register app change listener");
        return;
    }
    if (appChangeListener_ != nullptr) {
        HILOGI("appChangeListener already registered, skip duplicate registration");
        return;
    }
    appChangeListener_ = new (std::nothrow) AbilityStateListener(shared_from_this());
    if (appChangeListener_ == nullptr) {
        HILOGE("Failed to create AbilityStateListener: out of memory");
        return;
    }
    int32_t result = appManager->RegisterApplicationStateObserver(appChangeListener_);
    if (result != ERR_OK) {
        HILOGE("RegisterApplicationStateObserver failed: %{public}d", result);
        appChangeListener_ = nullptr;
        return;
    }
    // 校准小艺前台状态初值，后续由 OnAppStateChanged 持续维护
    isCeliaForeground_.store(MechJudgeCeliaFront());
    HILOGI("RegisterAbilityStateChangeListener success");
}

void MotionManager::UnRegisterAbilityStateChangeListener()
{
    auto appManager = GetAppManagerInstance();
    if (appManager == nullptr) {
        HILOGE("appManager is null, cannot unregister app change listener");
        return;
    }

    if (appChangeListener_ != nullptr) {
        int32_t result = appManager->UnregisterApplicationStateObserver(appChangeListener_);
        if (result != ERR_OK) {
            HILOGW("UnregisterApplicationStateObserver failed: %{public}d", result);
        }
        appChangeListener_ = nullptr;
    }
    HILOGD("UnRegisterAbilityStateChangeListener over");
}

void MotionManager::ConnectServiceExtension(
    AAFwk::WantParams wantParams)
{
    HILOGI("connect service extension start");
    AAFwk::Want want;
    AppExecFwk::ElementName element("", "com.example.hmos.aibase", "WakeUpExtAbility", "");
    HILOGI("connect service extension bundleName:com.example.hmos.aibase, abilityName:WakeUpExtAbility");
    want.SetElement(element);
    want.SetParams(wantParams);
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    int32_t ret = AAFwk::AbilityManagerClient::GetInstance()->StartAbility(want);
    HILOGI("connect service extension startAbility ret: %{public}d", ret);
    IPCSkeleton::SetCallingIdentity(identity);
}

int32_t MotionManager::ConnectAbility()
{
    HILOGI("connect ability start");
    if (isFirstConnectedAbilityForground) {
        HILOGW("ability forground, connect ability fail, isFirstConnectedAbilityForground:%{public}d",
            isFirstConnectedAbilityForground);
        return -1;
    }
    if (GetDeviceType() != static_cast<uint8_t>(MechType::WHEEL_BASE)) {
        HILOGW("not WHEEL_BASE, connect ability fail");
        return -1;
    }
    if (MechConnectManager::GetInstance().GetMechState(GetMechId()) != AttachmentStateMap::ATTACHED) {
        HILOGW("not ATTACHED, connect ability fail");
        return -1;
    }
    AAFwk::WantParams wantParams;
    wantParams.SetParam("launch_type", AAFwk::String::Box("robot_wakeup"));
    wantParams.SetParam("mechDeviceType", AAFwk::String::Box(""));
    wantParams.SetParam("mechId", AAFwk::Integer::Box(0));
    wantParams.SetParam("mechName", AAFwk::String::Box(""));
    ConnectServiceExtension(wantParams);
    return ERR_OK;
}

int32_t MotionManager::StartFirstConnectWindow()
{
    HILOGI("connect ability start");
    std::string shown = OHOS::system::GetParameter(PARAM_FIRST_CONNECT_SHOWN, "0");
    HILOGI("get first connect shown flag: %{public}s", shown.c_str());
    if (shown == "1") {
        HILOGW("first connect window already shown, skip");
        return -1;
    }
    AAFwk::Want want;
    AppExecFwk::ElementName element("", FIRST_CONNECT_BUNDLE_NAME, FIRST_CONNECT_ABILITY_NAME, "");
    want.SetElement(element);
    want.SetParam("bundleName", FIRST_CONNECT_BUNDLE_NAME);
    want.SetParam("ability.want.params.uiExtensionType", std::string("sys/commonUI"));
    std::string identity = IPCSkeleton::ResetCallingIdentity();
    int32_t ret = AAFwk::AbilityManagerClient::GetInstance()->RequestModalUIExtension(want);
    HILOGI("start associate assistant ability ret: %{public}d", ret);
    IPCSkeleton::SetCallingIdentity(identity);
    bool retSet = OHOS::system::SetParameter(PARAM_FIRST_CONNECT_SHOWN, "1");
    HILOGI("set first connect shown flag ret: %{public}d", retSet);
    return ERR_OK;
}

uint64_t MotionManager::GetStrackingTime()
{
    return trackingTime_;
}

void MotionManager::MechExecutionResultNotify(const std::shared_ptr<RegisterMechControlResultCmd> &cmd)
{
    HILOGD("start.");
    if (cmd == nullptr) {
        HILOGW("Result cmd is empty.");
        return;
    }
    uint16_t result = cmd->GetControlResult();
    uint16_t taskId = cmd->GetTaskId();
    HILOGD("Notify callback id: %{public}d", taskId);
    {
        std::unique_lock <std::mutex> lock(seqCallbackMutex_);
        if (seqCallbacks_.empty()) {
            HILOGI("The callback is empty.");
            return;
        }
        auto it = seqCallbacks_.find(taskId);
        if (it == seqCallbacks_.end()) {
            HILOGI("The callback is not found.");
            return;
        }
        MechNapiCommandCallbackInfo callbackInfo = it->second;
        HILOGI("callback info: %{public}s", callbackInfo.ToString().c_str());
        if (result != TASK_COMPLETED) {
            HILOGW("Task is running.");
            return;
        }
        std::string taskName = EVENT_THREAD_NAME + std::to_string(taskId);
        if (eventHandler_ != nullptr) {
            eventHandler_->RemoveTask(taskName);
        }
        if (callbackInfo.willLimitChange) {
            RotationAxesStatus currentStatus;
            {
                std::lock_guard<std::mutex> statusLock(statusMutex_);
                currentStatus = status_;
            }
            MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_, currentStatus);
        }
        if (IsLimited()) {
            HILOGI("Task is limit.");
            MechBodyControllerService::GetInstance()
                .NotifyOperationResult(callbackInfo.tokenId, callbackInfo.napiCmdId, ExecResult::LIMITED);
        } else {
            HILOGD("Task completed.");
            MechBodyControllerService::GetInstance().NotifyOperationResult(callbackInfo.tokenId,
                callbackInfo.napiCmdId, ExecResult::COMPLETED);
        }
    }
}

void MotionManager::MechWheelZoomNotify(const std::shared_ptr<RegisterMechWheelDataCmd> &cmd)
{
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on.");
        return;
    }

    CHECK_POINTER_RETURN(cmd, "cmd");
    WheelData data = cmd->GetWheelData();
    auto func = [this, data]() {
        HILOGI("MechWheelZoomNotify wheel data: degree %{public}d, speed %{public}d, speed_ratio %{public}u",
            data.degree, data.speed, data.speed_ratio);
        if (data.degree == 0) {
            HILOGI("MechWheelZoomNotify degree is zero");
            return;
        }
        if (wheelFilterCnt_ < WHEEL_FILTER_COUNT) {
            HILOGI("MechWheelZoomNotify wheelFilterCnt_ is %{public}d.", wheelFilterCnt_);
            wheelFilterCnt_++;
            return;
        }
        wheelFilterCnt_ = 0;

        std::shared_ptr<CameraInfo> cameraInfo = McCameraTrackingController::GetInstance().GetCurrentCameraInfo();
        if (cameraInfo == nullptr) {
            HILOGE("MechWheelZoomNotify current camera info is nullptr");
            return;
        }
        float currentZoom = cameraInfo->zoomFactor;
        int32_t keyEventNum = WHEEL_ZOOM_01X_EVENT_NUM;
        if (currentZoom > WHEEL_ZOOM_THRESHOLD + FLOAT_EPSILON) {
            int32_t left = static_cast<int32_t>(currentZoom * DECIMAL_SCALE) % DECIMAL_SCALE;
            HILOGI("MechWheelZoomNotify left is %{public}d, wheelCorretCnt_ %{public}d.", left, wheelCorretCnt_);
            if (left == 0) {
                keyEventNum = WHEEL_ZOOM_1X_EVENT_NUM;
                wheelCorretCnt_ = 0;
            } else if (wheelCorretCnt_ < WHEEL_CORRECT_COUNT) {
                keyEventNum = WHEEL_ZOOM_1X_EVENT_NUM;
                wheelCorretCnt_++;
            } else {
                keyEventNum = WHEEL_ZOOM_1X_EVENT_NUM - left;
                wheelCorretCnt_ = 0;
            }
        }

        for (int32_t i = 0; i < keyEventNum; i++) {
            data.speed > 0 ? MMIKeyEvent(CameraKeyEvent::ZOOM_OUT) : MMIKeyEvent(CameraKeyEvent::ZOOM_IN);
        }
    };
    CHECK_POINTER_RETURN(eventHandler_, "eventHandler_");
    eventHandler_->PostTask(func);
    return;
}

void ReportFocustrackingStartEvent()
{
    uint32_t tokenId = McCameraTrackingController::GetInstance().GetTokenIdOfCurrentCameraInfo();
    if (tokenId == 0) {
        // No token: The yuntai is connected and there are no camera or other applications open.
        // Simply click on the tracking switch on the yuntai and come here without a token ID
        HILOGI("tokenId not exist, report.");
        HisyseventUtils::DotReportFocustrackingStartEvent("");
    } else {
        MechBodyControllerService::JudgeAppEnableSwitchAndReportFocustrackingStartEvent(tokenId);
    }
}

void MotionManager::MechTrackingStatusNotify(const std::shared_ptr<CommonRegisterMechTrackingEnableCmd> &cmd)
{
    CHECK_POINTER_RETURN(cmd, "cmd");
    bool isEnabled = cmd->GetIsEnabled();
    HILOGI("Received mech tracking status notify, isEnabled: %{public}d.", isEnabled);
    if (isEnabled) {
        McCameraTrackingController::GetInstance().RefreshAutoCenterTimer();
    }
    TrackingEvent trackingEvent;
    std::shared_ptr<CommonSetMechCameraTrackingEnableCmd> tkCmd = nullptr;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        CHECK_POINTER_RETURN(deviceStatus_, "deviceStatus_ is empty.");
        if (!isEnabled) {
            trackingEvent = TrackingEvent::CAMERA_TRACKING_USER_DISABLED;
            deviceStatus_->isEnabled = false;
            deviceStatus_->trackingStatus = MechTrackingStatus::MECH_TK_DISABLE;
            tkCmd = factory.CreateSetMechCameraTrackingEnableCmd(deviceStatus_->trackingStatus);
            HILOGI("tkCmd is:MECH_TK_DISABLE.");
        } else {
            trackingEvent = TrackingEvent::CAMERA_TRACKING_USER_ENABLED;
            deviceStatus_->isEnabled = true;
            deviceStatus_->trackingStatus = MechTrackingStatus::MECH_TK_ENABLE_NO_TARGET;
            tkCmd = factory.CreateSetMechCameraTrackingEnableCmd(deviceStatus_->trackingStatus);
            HILOGI("tkCmd is:MECH_TK_ENABLE_NO_TARGET.");
            ReportFocustrackingStartEvent();
        }
    }
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_ is empty.");
    sendAdapter_->SendCommand(tkCmd);
    McControllerManager::GetInstance().OnTrackingEvent(mechId_, trackingEvent);
}

uint8_t MotionManager::CreateResponseTaskId()
{
    HILOGI("called");
    std::unique_lock<std::shared_mutex> responseReadLock(taskIdMutex_);
    if (lastTaskId_ >= UINT8_MAX) {
        HILOGE("the taskId is full, reorder the taskId.");
        lastTaskId_ = 0;
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        if (seqCallbacks_.find(0) == seqCallbacks_.end()) {
            return 0;
        }
    }
    // Skip ids still present in seqCallbacks_ so uint8 wrap-around never
    // collides with an in-flight callback entry.
    for (uint32_t probe = 0; probe <= UINT8_MAX; ++probe) {
        uint8_t taskId = ++lastTaskId_;
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        if (seqCallbacks_.find(taskId) == seqCallbacks_.end()) {
            HILOGI("end, new taskId is %{public}d", taskId);
            return taskId;
        }
    }
    // All 256 ids are in use (unreachable in practice: entries are bounded by
    // duration + RESPONSE_TIMEOUT). Keep the historical wrap-around fallback.
    HILOGW("all response taskIds are in use, wrap around.");
    return ++lastTaskId_;
}

uint16_t MotionManager::CreateRotateTaskId()
{
    HILOGI("called");
    std::unique_lock<std::shared_mutex> responseReadLock(taskIdMutex_);
    if (taskId_ >= UINT16_MAX) {
        HILOGE("the taskId is full, reorder the taskId.");
        taskId_ = 1;
        return 1;
    }
    uint16_t taskId = ++taskId_;
    HILOGI("end, new taskId is %{public}d", taskId);
    return taskId;
}

bool MotionManager::IsLimited()
{
    HILOGI("isLimited.");
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        // The roll axis data is inaccurate and should not be used as the current judgment criterion.
        if (deviceStatus_->rotationAxesStatus.pitchLimited == RotationAxisLimited::NOT_LIMITED &&
            deviceStatus_->rotationAxesStatus.yawLimited == RotationAxisLimited::NOT_LIMITED) {
            return false;
        }
    }
    return true;
}

bool MotionManager::IsLimited(const float &negMax, const float &posMax, const float &position)
{
    if (negMax < 0 && posMax < 0 && position < negMax && position > posMax) {
        return true;
    }
    if (negMax > 0 && posMax > 0 && position < negMax && position > posMax) {
        return true;
    }
    if (negMax < 0 && posMax > 0) {
        if (position > 0 && position > posMax) {
            return true;
        }
        if (position < 0 && position < negMax) {
            return true;
        }
    }
    return false;
}

void SetTimeout()
{
    HILOGI("MotionManager start.");
}

MotionManager::MotionManager(const std::shared_ptr<TransportSendAdapter> sendAdapter, int32_t mechId,
    bool isFirstConnect, const uint32_t &deviceIdentifier)
    : sendAdapter_(sendAdapter), mechId_(mechId), isFirstConnect_(isFirstConnect), deviceIdentifier_(deviceIdentifier)
{
    HILOGI("MotionManager start.");

    deviceStatus_ = std::make_shared<DeviceStatus>();
    deviceStatus_->rotateSpeedLimit.speedMin.yawSpeed = DEGREE_CIRCLED_MIN;
    deviceStatus_->rotateSpeedLimit.speedMin.rollSpeed = DEGREE_CIRCLED_MIN;
    deviceStatus_->rotateSpeedLimit.speedMin.pitchSpeed = DEGREE_CIRCLED_MIN;
    deviceStatus_->rotateSpeedLimit.speedMax.yawSpeed = DEGREE_CIRCLED_MAX;
    deviceStatus_->rotateSpeedLimit.speedMax.rollSpeed = DEGREE_CIRCLED_MAX;
    deviceStatus_->rotateSpeedLimit.speedMax.pitchSpeed = DEGREE_CIRCLED_MAX;

    HILOGI("MotionManager end.");
}

void MotionManager::DfxGetSendCmdInfo(uint16_t cmdType, uint8_t result)
{
    HILOGI("enter");
    if (result != 0) {
        std::lock_guard<std::mutex> lock(sendCmdInfoMutex_);
        bool cmdWordExists = false;
        for (const auto& cmdInfo : sendCmdInfo_) {
            if (cmdInfo.cmdWord == cmdType) {
                cmdWordExists = true;
                break;
            }
        }
        if (!cmdWordExists) {
            SendCmdInfo info;
            info.cmdWord = cmdType;
            info.errorCode = result;
            sendCmdInfo_.push_back(info);
        }
    }
}

void MotionManager::UpdateSendCmdInfoToDfx()
{
    std::lock_guard<std::mutex> lock(sendCmdInfoMutex_);
    HILOGI("start. nums:%{public}zu", sendCmdInfo_.size());
    size_t topCount = std::min(sendCmdInfo_.size(), static_cast<size_t>(CMD_WORD_NUM));

    for (size_t i = 0; i < topCount; ++i) {
        controlInfo_.cmdWord.push_back(sendCmdInfo_[i].cmdWord);
        controlInfo_.errorCode.push_back(sendCmdInfo_[i].errorCode);
    }
    SendCmdInfo cmdInfo;
    if (sendCmdInfo_.size() > CMD_WORD_NUM) {
        cmdInfo.cmdWord = 0;
        cmdInfo.errorCode = static_cast<uint16_t>(sendCmdInfo_.size());
        controlInfo_.cmdWord.push_back(cmdInfo.cmdWord);
        controlInfo_.errorCode.push_back(cmdInfo.errorCode);
    }
    // 清空set中的数据
    sendCmdInfo_.clear();
}

void MotionManager::InitDfxInfo()
{
    HILOGI("InitDfxInfo start.");
    // 连接且吸附初始化DFX
    if (deviceStatus_->stateInfo.isPhoneOn) {
        ResetControlInfo();
        // 初始化在前台的APP的数据
        auto appManager = GetAppManagerInstance();
        if (appManager == nullptr) {
            HILOGE("appManager is null, cannot check foreground app");
            return;
        }
        std::vector<AppExecFwk::AppStateData> foregroundApps;
        int32_t ret = appManager->GetForegroundApplications(foregroundApps);
        if (ret != 0) {
            HILOGE("Failed to get foreground applications, ret: %{public}d", ret);
            return;
        }
        for (auto appStateData: foregroundApps) {
            if (appStateData.bundleName == SCENEBOARD_BUNDLE_NAME) {
                continue;
            }
            UpdateAppForegroundInfo(appStateData);
        }
    }
}

void MotionManager::ResetControlInfo()
{
    std::lock_guard<std::mutex> lock(controlInfoMutex_);
    controlInfo_.upWard = 0;
    controlInfo_.downWard = 0;
    controlInfo_.turnLeft = 0;
    controlInfo_.turnRight = 0;
    controlInfo_.fastRotation = 0;
    controlInfo_.landScapePortrait = 0;
    controlInfo_.cameraMode = 0;
    controlInfo_.trackingDuration = 0;
    controlInfo_.cameraType = 0;
    controlInfo_.zoomRatio = 0.0f;
    controlInfo_.obstacleNumber = 0;
    controlInfo_.cliffNumber = 0;
    controlInfo_.successNumber = 0;
    controlInfo_.failNumber = 0;
    controlInfo_.deviceType = 0;
    controlInfo_.stickNum = 0;
    controlInfo_.connectCode = 0;
    controlInfo_.connectDelay = 0;
    controlInfo_.cameraStatus = 0;

    controlInfo_.appName.clear();
    controlInfo_.appName.resize(MAX_DFX_APP_NUM);
    controlInfo_.existenceTime.clear();
    controlInfo_.existenceTime.resize(MAX_DFX_APP_NUM);
    controlInfo_.cmdWord.clear();
    controlInfo_.cmdWord.resize(MAX_DFX_APP_NUM);
    controlInfo_.errorCode.clear();
    controlInfo_.errorCode.resize(MAX_DFX_APP_NUM);
    controlInfo_.packageName.clear();
}

MechkitControlInfo MotionManager::GetDfxInfo()
{
    std::lock_guard<std::mutex> lock(controlInfoMutex_);
    UpdateSendCmdInfoToDfx();
    return controlInfo_;
}

void MotionManager::SetDfxConnectDelay(uint32_t delayTime)
{
    std::lock_guard<std::mutex> lock(controlInfoMutex_);
    controlInfo_.connectDelay = delayTime;
}

void MotionManager::GetDfxDeviceTypeInfo()
{
    std::lock_guard<std::mutex> lock(controlInfoMutex_);
    if (protocolVer_ == 0x01) {
        controlInfo_.deviceType = static_cast<uint8_t>(MechType::PORTABLE_GIMBAL);
    } else {
        controlInfo_.deviceType = static_cast<uint8_t>(deviceBaseInfo_.devType);
    }
}

int32_t MotionManager::Init()
{
    HILOGI("MotionManager Init start");

    int32_t result = GetProtocolVer();
    if (result == MECH_CONNECT_FAILED) {
        return MECH_CONNECT_FAILED;
    }

    int32_t protocolInitResult = InitDeviceProtocolInfo();
    if (protocolInitResult != ERR_OK) {
        return protocolInitResult;
    }
    factory.SetFactoryDevType(deviceBaseInfo_.devType);
    GetMechLimitInfo();
    if (protocolVer_ == 0x01) {
        auto hidCmd = factory.CreateSetMechHidPreemptiveCmd(false);
        CHECK_POINTER_RETURN_VALUE(hidCmd, MECH_CONNECT_FAILED, "hidCmd is empty.");
        sendAdapter_->SendCommand(hidCmd, CMD_SEND_INTERVAL);
    }

    SetMechTkEnableNoTarget();

    PerformPresetAction(PresetAction::NOD, CMD_SEND_INTERVAL * BIT_OFFSET_3);
    eventThread_ = std::thread(&MotionManager::StartEvent, this);
    std::unique_lock<std::mutex> lock(eventMutex_);
    bool eventHandlerReady = eventCon_.wait_for(lock, std::chrono::seconds(EVENT_HANDLER_INIT_TIMEOUT_SECONDS),
        [this] {
            return eventHandler_ != nullptr;
        });
    if (!eventHandlerReady) {
        HILOGE("eventHandler_ init timeout, StartEvent may have failed.");
        return MECH_CONNECT_FAILED;
    }

    startTrackingChecker_ = true;
    trackingCheckerThread_ = std::make_unique<std::thread>(&MotionManager::TrackingChecker, this);
    InitDfxInfo();
    GetDfxDeviceTypeInfo();
    HILOGI("MotionManager Init end.");
    return ERR_OK;
}

int32_t MotionManager::InitDeviceProtocolInfo()
{
    factory.SetFactoryProtocolVer(protocolVer_);
    if (protocolVer_ == 0x01) {
        GetMechRealName();
    } else if (protocolVer_ >= 0x02) {
        SetProtocolVer();
        int32_t ret = GetDeviceBaseInfo();
        if (ret != ERR_OK) {
            HILOGE("GetDeviceBaseInfo failed");
            return ret;
        }
        GetDeviceCapabilityInfo();
        if (deviceBaseInfo_.devType == static_cast<uint8_t>(MechType::WHEEL_BASE)) {
            GetWheelCapabilityInfo();
            GetWheelMovementCapabilityInfo();
            if (isFirstConnect_) {
                SetDevicePairingInfo(deviceIdentifier_);
            }
        }
        GetDeviceStateInfo();
        TrggerMechLocationReport();
    } else {
        HILOGW("Unknown protocol version: %{public}d", protocolVer_);
    }
    return ERR_OK;
}

void MotionManager::SetMechTkEnableNoTarget()
{
    HILOGI("start");
    if (deviceBaseInfo_.devType == static_cast<uint8_t>(MechType::WHEEL_BASE) && isFirstConnect_ &&
        MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGI("Wheel base device first connect is not attached, skip sending tracking enable command.");
        isFirstConnectWheelBase_ = true;
        return;
    }
}

void MotionManager::TrackingChecker()
{
    HILOGI("TrackingChecker thread started");
    while (startTrackingChecker_.load()) {
        bool shouldProcessTracking = false;
        {
            std::unique_lock<std::mutex> lock(deviceStatusMutex_);
            shouldProcessTracking = (deviceStatus_->trackingStatus == MechTrackingStatus::MECH_TK_ENABLE_WITH_TARGET);
        }

        if (shouldProcessTracking) {
            ProcessTrackingStatus();
        }

        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

void MotionManager::ProcessTrackingStatus()
{
    auto currentTime = std::chrono::steady_clock::now();
    auto timeDiff = std::chrono::duration_cast<std::chrono::milliseconds>(currentTime - lastTrackingFrameTime_).count();
    if (timeDiff <= TRACKING_CHECKER_INTERVAL) {
        return;
    }
    std::shared_ptr<CommonSetMechCameraTrackingEnableCmd> tkCmd = nullptr;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        deviceStatus_->trackingStatus = MechTrackingStatus::MECH_TK_ENABLE_NO_TARGET;
        tkCmd = factory.CreateSetMechCameraTrackingEnableCmd(deviceStatus_->trackingStatus);
    }

    HILOGI("Tracking status set to MECH_TK_ENABLE_NO_TARGET due to inactivity.");
    if (sendAdapter_ != nullptr) {
        sendAdapter_->SendCommand(tkCmd);
    }
}

int32_t MotionManager::GetProtocolVer()
{
    HILOGI("start");
    std::shared_ptr<GetMechProtocolVerCmd> protocolVerCmd = factory.CreateGetMechProtocolVerCmd();
    CHECK_POINTER_RETURN_VALUE(protocolVerCmd, MECH_CONNECT_FAILED, "protocolVerCmd is empty.");
    auto protocolVerCallback = [this, protocolVerCmd]() {
        std::lock_guard<std::mutex> lock(protocolVerMutex_);
        protocolVerCon_.notify_all();
        protocolVer_ = protocolVerCmd->GetParams();
        HILOGI("device callback protocol version: %{public}d", protocolVer_);
        };

    protocolVerCmd->SetResponseCallback(protocolVerCallback);
    protocolVerCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN_VALUE(sendAdapter_, MECH_CONNECT_FAILED, "sendAdapter_");
    sendAdapter_->SendCommand(protocolVerCmd);
    {
        std::unique_lock<std::mutex> lock(protocolVerMutex_);

        bool protocolVerReady = protocolVerCon_.wait_for(lock, std::chrono::seconds(3), [this] {
            return protocolVer_ >= static_cast<uint8_t>(ProtocolVersion::V01);
        });
        if (!protocolVerReady) {
            MechConnectManager::GetInstance().NotifyMechState(mechId_, false, true);
            return MECH_CONNECT_FAILED;
        }
    }
    HILOGI("end");
    return ERR_OK;
}

void MotionManager::SetProtocolVer()
{
    HILOGI("start");
    std::shared_ptr<NormalSetMechProtocolVerCmd> protocolVerCmd = factory.CreateNormalSetMechProtocolVerCmd(0x02);
    CHECK_POINTER_RETURN(protocolVerCmd, "protocolVerCmd is empty.");

    protocolVerCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(protocolVerCmd);
    HILOGI("end");
}

void MotionManager::GetMechRealName()
{
    HILOGI("start");
    std::shared_ptr<GetMechRealNameCmd> realNameCmd = factory.CreateGetMechRealNameCmd();
    CHECK_POINTER_RETURN(realNameCmd, "RealNameCmd is empty.");
    auto nameCallback = [this, realNameCmd]() {
        std::string realName = realNameCmd->GetParams();
        SetDeviceRealName(realName);
        HILOGI("device callback real name: %{public}s", GetAnonymStr(realName).c_str());
    };

    realNameCmd->SetResponseCallback(nameCallback);
    realNameCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(realNameCmd);
    HILOGI("end");
}

int32_t MotionManager::GetDeviceBaseInfo()
{
    HILOGI("start");
    std::shared_ptr<NormalGetMechBaseInfoCmd> baseInfoCmd = factory.CreateGetMechBaseInfoCmd();
    CHECK_POINTER_RETURN_VALUE(baseInfoCmd, MECH_CONNECT_FAILED, "baseInfoCmd is empty.");

    auto baseInfoCallback = [this, baseInfoCmd]() {
        deviceBaseInfo_ = baseInfoCmd->GetParams();
        SetDeviceRealName(baseInfoCmd->GetParams().realName);
        HILOGI("device callback real name: %{public}s, devType: %{public}d",
            GetAnonymStr(baseInfoCmd->GetParams().realName).c_str(), deviceBaseInfo_.devType);
        if (deviceBaseInfo_.devType != static_cast<uint8_t>(MechType::PORTABLE_GIMBAL) &&
            deviceBaseInfo_.devType != static_cast<uint8_t>(MechType::WHEEL_BASE)) {
            std::shared_ptr<SetMechDisconnectCmd> disconnectCmd = factory.CreateSetMechDisconnectCmd(0x00);
            CHECK_POINTER_RETURN(disconnectCmd, "disconnectCmd is empty.");
            sendAdapter_->SendCommand(disconnectCmd);
        }
        MechConnectManager::GetInstance().SetMechType(mechId_, static_cast<MechType>(deviceBaseInfo_.devType));
        {
            std::lock_guard<std::mutex> lock(deviceBaseInfoMutex_);
            deviceBaseInfoReady_ = true;
        }
        deviceBaseInfoCon_.notify_all();
    };

    baseInfoCmd->SetResponseCallback(baseInfoCallback);
    baseInfoCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN_VALUE(sendAdapter_, MECH_CONNECT_FAILED, "sendAdapter_");
    sendAdapter_->SendCommand(baseInfoCmd);
    {
        std::unique_lock<std::mutex> lock(deviceBaseInfoMutex_);
        bool ready = deviceBaseInfoCon_.wait_for(lock, std::chrono::seconds(3), [this] {
            return deviceBaseInfoReady_;
        });
        if (!ready) {
            MechConnectManager::GetInstance().NotifyMechState(mechId_, false);
            HILOGE("GetDeviceBaseInfo timeout");
            return MECH_CONNECT_FAILED;
        }
    }
    HILOGI("end");
    return ERR_OK;
}

void MotionManager::GetDeviceCapabilityInfo()
{
    HILOGI("start");
    std::shared_ptr<NormalGetMechCapabilityInfoCmd> capabilityInfoCmd = factory.CreateGetMechCapabilityInfoCmd();
    CHECK_POINTER_RETURN(capabilityInfoCmd, "capabilityInfoCmd is empty.");
    auto capabilityInfoCallback = [this, capabilityInfoCmd]() {
        deviceCapabilityInfo_ = capabilityInfoCmd->GetParams();
        HILOGI("device callback deviceCapabilityInfo_ ok");
        };

    capabilityInfoCmd->SetResponseCallback(capabilityInfoCallback);
    capabilityInfoCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(capabilityInfoCmd);
    HILOGI("end");
}

void MotionManager::GetDeviceStateInfo()
{
    HILOGI("start");
    std::shared_ptr<NormalGetMechStateInfoCmd> stateInfoCmd = factory.CreateGetMechStateInfoCmd();
    CHECK_POINTER_RETURN(stateInfoCmd, "stateInfoCmd is empty.");
    auto stateInfoCallback = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()), stateInfoCmd]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        DeviceStateInfo info = stateInfoCmd->GetParams();
        {
            std::lock_guard<std::mutex> lock(sharedThis->deviceStatusMutex_);
            sharedThis->deviceStatus_->stateInfo.isPhoneOn = info.attached;
        }
        if (MechConnectManager::GetInstance().GetMechState(sharedThis->mechId_) !=
            static_cast<AttachmentStateMap>(info.attached)) {
            sharedThis->HandleMechPlacementChange(info.attached);
        }
        HILOGI("device callback deviceStateInfo_ ok");
        };

    auto stateInfoTimeoutCallback = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()), stateInfoCmd,
        stateInfoCallback]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        stateInfoCmd->SetResponseCallback(stateInfoCallback);
        CHECK_POINTER_RETURN(sharedThis->sendAdapter_, "sendAdapter_");
        sharedThis->sendAdapter_->SendCommand(stateInfoCmd);
        };

    stateInfoCmd->SetResponseCallback(stateInfoCallback);
    stateInfoCmd->SetTimeoutResetCallback(stateInfoTimeoutCallback);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(stateInfoCmd);
    HILOGI("end");
}

void MotionManager::GetMechLimitInfo()
{
    HILOGI("start");
    std::shared_ptr<CommonGetMechLimitInfoCmd> limitCmd = factory
        .CreateGetMechLimitInfoCmd();
    CHECK_POINTER_RETURN(limitCmd, "CapabilityInfoCmd is empty.");
    auto limitCallback = [this, limitCmd]() {
        auto rawParams = limitCmd->GetParams();
        auto params = rawParams;
        {
            std::unique_lock <std::mutex> lock(this->deviceStatusMutex_);
            this->deviceStatus_->rotationLimit = rawParams;
            FormatLimit(params);
            this->deviceStatus_->rotationLimitWithOffset = params;
        }
        JudgingYawLimit(params);
    };

    limitCmd->SetResponseCallback(limitCallback);
    limitCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(limitCmd);
    HILOGI("end");
}

void MotionManager::GetWheelCapabilityInfo()
{
    HILOGI("start");
    std::shared_ptr<WheelGetMechCapabilityInfoCmd> wheelCapabilityInfoCmd =
        factory.CreateWheelGetMechCapabilityInfoCmd();
    CHECK_POINTER_RETURN(wheelCapabilityInfoCmd, "wheelCapabilityInfoCmd is empty.");
    auto wheelCapabilityInfoCallback = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()),
        wheelCapabilityInfoCmd]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        {
            std::lock_guard<std::mutex> lock(sharedThis->wheelCapabilityInfoMutex_);
            sharedThis->wheelCapabilityInfo_ = wheelCapabilityInfoCmd->GetParams();
        }
        HILOGI("device callback wheelCapabilityInfo_ ok");
    };

    wheelCapabilityInfoCmd->SetResponseCallback(wheelCapabilityInfoCallback);
    wheelCapabilityInfoCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(wheelCapabilityInfoCmd);
    HILOGI("end");
}

bool MotionManager::isSupportMoveCapability(ActionType type)
{
    HILOGI("start");
    uint32_t index = static_cast<uint32_t>(type) / 32;
    uint32_t bit_index = static_cast<uint32_t>(type) % 32;
    if (index >= MAX_CAPABILITY_BIT_NUM) {
        HILOGE("type: %{public}d", type);
        return false;
    }
    if ((g_capabilityInfo[index] & (1U << bit_index)) == 0) {
        return false;
    } else {
        return true;
    }
}

bool MotionManager::isNeedSendTrackingData(ActionType type)
{
    return type == ActionType::GREET_MODE;
}

void MotionManager::GetWheelMovementCapabilityInfo()
{
    HILOGI("start");
    std::shared_ptr<WheelGetMechMovementCapabilityCmd> WheelGetMechMoveCapabilityCmd =
        factory.CreateWheelGetMechMovementCapabilityCmd();
    CHECK_POINTER_RETURN(WheelGetMechMoveCapabilityCmd, "WheelGetMechMovementCapabilityCmd is empty.");
    auto wheelMoveCapabilityCallback = [this, WheelGetMechMoveCapabilityCmd]() {
        HILOGI("device callback wheelMoveCapabilityInfo_ ok");
        if (deviceCapabilityInfo_.centerAble) {
            uint32_t index = static_cast<uint32_t>(ActionType::HEAD_TURN_TO_BASE) / 32;
            uint32_t bitIndex = static_cast<uint32_t>(ActionType::HEAD_TURN_TO_BASE) % 32;
            if (index < MAX_CAPABILITY_BIT_NUM) {
                g_capabilityInfo[index] |= (1U << bitIndex);
                HILOGI("Set HEAD_TURN_TO_BASE capability bit, centerAble: %{public}u",
                    deviceCapabilityInfo_.centerAble);
            }
        }
    };

    WheelGetMechMoveCapabilityCmd->SetResponseCallback(wheelMoveCapabilityCallback);
    WheelGetMechMoveCapabilityCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(WheelGetMechMoveCapabilityCmd);
    HILOGI("end");
}

void MotionManager::FormatLimit(RotateDegreeLimit &params)
{
    // Guard against non-finite device values: NaN/inf would never converge in the loops
    // below and this function runs while deviceStatusMutex_ is held.
    if (!std::isfinite(params.posMax.yaw) || !std::isfinite(params.negMax.yaw)) {
        HILOGE("FormatLimit skipped: non-finite limit, posMax.yaw: %{public}f, negMax.yaw: %{public}f",
            params.posMax.yaw, params.negMax.yaw);
        return;
    }
    bool flag = params.posMax.yaw > NO_LIMIT_MAX;
    while (flag) {
        params.posMax.yaw -= DEGREE_CIRCLED_MAX;
        flag = params.posMax.yaw > NO_LIMIT_MAX;
    }
    flag = params.posMax.yaw < NO_LIMIT_MIN;
    while (flag) {
        params.posMax.yaw += DEGREE_CIRCLED_MAX;
        flag = params.posMax.yaw < NO_LIMIT_MIN;
    }
    flag = params.negMax.yaw > NO_LIMIT_MAX;
    while (flag) {
        params.negMax.yaw -= DEGREE_CIRCLED_MAX;
        flag = params.negMax.yaw > NO_LIMIT_MAX;
    }
    flag = params.negMax.yaw < NO_LIMIT_MIN;
    while (flag) {
        params.negMax.yaw += DEGREE_CIRCLED_MAX;
        flag = params.negMax.yaw < NO_LIMIT_MIN;
    }
}

void MotionManager::SetDevicePairingInfo(const uint32_t deviceIdentifier)
{
    HILOGI("start");
    std::shared_ptr<SetMechDevicePairingInfoCmd> pairingInfoCmd = factory
        .CreateSetMechDevicePairingInfoCmd(deviceIdentifier);
    CHECK_POINTER_RETURN(pairingInfoCmd, "pairingInfoCmd is empty.");
    auto pairingInfoCallback = [this, pairingInfoCmd]() {
        auto result = pairingInfoCmd->GetResult();
        DfxGetSendCmdInfo(pairingInfoCmd->GetCmdType(), result);
        HILOGI("device callback devicePairingInfo_  result: %{public}d", result);
    };

    pairingInfoCmd->SetResponseCallback(pairingInfoCallback);
    pairingInfoCmd->SetTimeoutCallback(SetTimeout);
    CHECK_POINTER_RETURN(sendAdapter_, "sendAdapter_");
    sendAdapter_->SendCommand(pairingInfoCmd);
    HILOGI("end");
}

void MotionManager::RegisterEventListener()
{
    HILOGI("RegisterEventListener start.");
    if (mechEventListener_ == nullptr) {
        HILOGI("RegisterReceiveListener create.");
        mechEventListener_ = std::make_shared<MechEventListenerImpl>(shared_from_this());
    }
    RegisterEventListenerV01();
    RegisterBaseEvents();
    RegisterExtendedAndTrackingEvents();
    HILOGI("RegisterEventListener end.");
}

void MotionManager::RegisterBaseEvents()
{
    std::shared_ptr<CommandBase> attitudeCmd = factory.CreateRegisterMechPositionInfoCmd();
    CHECK_POINTER_RETURN(attitudeCmd, "PositionInfoCmd is empty.");
    {
        std::lock_guard<std::mutex> lock(notifyListenerMutex_);
        notifyListenerType_.push_back(attitudeCmd->GetCmdType());
    }
    SubscriptionCenter::GetInstance().Subscribe(attitudeCmd->GetCmdType(), mechEventListener_);

    std::shared_ptr<CommandBase> buttonEventCmd = factory.CreateRegisterMechCameraKeyEventCmd();
    CHECK_POINTER_RETURN(buttonEventCmd, "CameraKeyEventCmd is empty.");
    {
        std::lock_guard<std::mutex> lock(notifyListenerMutex_);
        notifyListenerType_.push_back(buttonEventCmd->GetCmdType());
    }
    SubscriptionCenter::GetInstance().Subscribe(buttonEventCmd->GetCmdType(), mechEventListener_);

    std::shared_ptr<CommandBase> paramCmd = factory.CreateRegisterMechStateInfoCmd();
    CHECK_POINTER_RETURN(paramCmd, "StateInfoCmd is empty.");
    {
        std::lock_guard<std::mutex> lock(notifyListenerMutex_);
        notifyListenerType_.push_back(paramCmd->GetCmdType());
    }
    SubscriptionCenter::GetInstance().Subscribe(paramCmd->GetCmdType(), mechEventListener_);
}

void MotionManager::RegisterExtendedAndTrackingEvents()
{
    if (protocolVer_ >= 0x02) {
        std::shared_ptr<CommandBase> paramCmd = factory.CreateRegisterMechGenericEventCmd();
        CHECK_POINTER_RETURN(paramCmd, "GenericInfoCmd is empty.");
        {
            std::lock_guard<std::mutex> lock(notifyListenerMutex_);
            notifyListenerType_.push_back(paramCmd->GetCmdType());
        }
        SubscriptionCenter::GetInstance().Subscribe(paramCmd->GetCmdType(), mechEventListener_);
    }
    if (protocolVer_ >= 0x02 && deviceBaseInfo_.devType == static_cast<uint8_t>(MechType::WHEEL_BASE)) {
        std::shared_ptr<CommandBase> cliffInfoCmd = factory.CreateRegisterMechCliffInfoCmd();
        CHECK_POINTER_RETURN(cliffInfoCmd, "CliffInfoCmd is empty.");
        {
            std::lock_guard<std::mutex> lock(notifyListenerMutex_);
            notifyListenerType_.push_back(cliffInfoCmd->GetCmdType());
        }
        SubscriptionCenter::GetInstance().Subscribe(cliffInfoCmd->GetCmdType(), mechEventListener_);

        std::shared_ptr<CommandBase> obstacleInfoCmd = factory.CreateRegisterMechObstacleInfoCmd();
        CHECK_POINTER_RETURN(obstacleInfoCmd, "ObstacleInfoCmd is empty.");
        {
            std::lock_guard<std::mutex> lock(notifyListenerMutex_);
            notifyListenerType_.push_back(obstacleInfoCmd->GetCmdType());
        }
        SubscriptionCenter::GetInstance().Subscribe(obstacleInfoCmd->GetCmdType(), mechEventListener_);
    }
    std::shared_ptr<CommandBase> tkEnableCmd = factory.CreateRegisterMechTrackingEnableCmd();
    CHECK_POINTER_RETURN(tkEnableCmd, "tkEnableCmd is empty.");
    {
        std::lock_guard<std::mutex> lock(notifyListenerMutex_);
        notifyListenerType_.push_back(tkEnableCmd->GetCmdType());
    }
    SubscriptionCenter::GetInstance().Subscribe(tkEnableCmd->GetCmdType(), mechEventListener_);
}

void MotionManager::RegisterEventListenerV01()
{
    HILOGI("RegisterEventListenerV01 start.");
    if (protocolVer_ == 0x01) {
        std::shared_ptr<CommandBase> executionResultCmd = factory.CreateRegisterMechControlResultCmd();
        CHECK_POINTER_RETURN(executionResultCmd, "ControlResultCmd is empty.");
        {
            std::lock_guard<std::mutex> lock(notifyListenerMutex_);
            notifyListenerType_.push_back(executionResultCmd->GetCmdType());
        }
        SubscriptionCenter::GetInstance().Subscribe(executionResultCmd->GetCmdType(), mechEventListener_);
    }
    if (protocolVer_ == 0x01) {
        std::shared_ptr<CommandBase> wheelCmd = factory.CreateRegisterMechWheelDataCmd();
        CHECK_POINTER_RETURN(wheelCmd, "WheelDataCmd is empty.");
        {
            std::lock_guard<std::mutex> lock(notifyListenerMutex_);
            notifyListenerType_.push_back(wheelCmd->GetCmdType());
        }
        SubscriptionCenter::GetInstance().Subscribe(wheelCmd->GetCmdType(), mechEventListener_);
    }

    HILOGI("RegisterEventListenerV01 end.");
}

void MotionManager::StartEvent()
{
    HILOGI("StartEvent start");
    prctl(PR_SET_NAME, EVENT_THREAD_NAME.c_str());
    auto runner = AppExecFwk::EventRunner::Create(false);
    {
        std::lock_guard<std::mutex> lock(eventMutex_);
        if (runner != nullptr) {
            HILOGE("Runner create success");
            eventHandler_ = std::make_shared<OHOS::AppExecFwk::EventHandler>(runner);
            eventCon_.notify_one();
        } else {
            HILOGE("Runner create failed");
        }
    }
    if (eventHandler_) {
        HILOGI("eventHandler_ create success");
        CHECK_POINTER_RETURN(runner, "runner");
        runner->Run();
    } else {
        HILOGI("eventHandler_ create failed");
    }
    HILOGI("StartEvent end");
}

MotionManager::~MotionManager()
{
    HILOGI("~MotionManager start.");
    if (eventHandler_ != nullptr) {
        eventHandler_->GetEventRunner()->Stop();
        if (eventThread_.joinable()) {
            eventThread_.join();
        }
        eventHandler_ = nullptr;
    } else {
        HILOGE("eventHandler_ is nullptr");
    }

    if (trackingCheckerThread_ != nullptr) {
        startTrackingChecker_ = false;
        if (trackingCheckerThread_->joinable()) {
            trackingCheckerThread_->join();
        }
    }
    HILOGI("~MotionManager end.");
}

void MotionManager::UnRegisterNotifyEvent()
{
    if (notifyListenerType_.empty()) {
        HILOGE("The notifyListenerType_ is empty.");
        return;
    }
    {
        std::lock_guard<std::mutex> lock(notifyListenerMutex_);
        for (int32_t notifyListenerType : notifyListenerType_) {
            HILOGD("Start UnSubscribe. Type: %{public}d.", notifyListenerType);
            SubscriptionCenter::GetInstance().UnSubscribe(notifyListenerType, mechEventListener_);
            HILOGD("UnSubscribe over. Type: %{public}d.", notifyListenerType);
        }
    }
    mechEventListener_ = nullptr;
}

void MotionManager::TrggerMechLocationReport()
{
    std::shared_ptr<NormalSetMechLocationReportCmd> cmd =
        factory.CreateSetMechLocationReportCmd(1, MECH_LOCATION_REPORT_INTERVAL);

    auto cmdCallback = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()), cmd] () {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        HILOGI("NormalSetMechLocationReportCmd callback %{public}u", cmd->GetResult());
        sharedThis->DfxGetSendCmdInfo(cmd->GetCmdType(), cmd->GetResult());
    };
    cmd->SetResponseCallback(cmdCallback);

    cmd->SetTimeoutCallback([] () {
        HILOGE("NormalSetMechLocationReportCmd timeout");
    });

    sendAdapter_->SendCommand(cmd);
}

RotateToLocationParam GenerateRotateToLocationParam(const RotateParam &param)
{
    RotateToLocationParam rotateToLocationParam;
    rotateToLocationParam.yawRadian = param.degree.yaw;
    rotateToLocationParam.rollRadian = param.degree.roll;
    rotateToLocationParam.pitchRadian = param.degree.pitch;
    rotateToLocationParam.rotateTime = param.duration;
    if (param.isRelative) {
        rotateToLocationParam.rotateMap = 0b00010111;
    } else {
        rotateToLocationParam.rotateMap = 0b00010111;
    }
    return rotateToLocationParam;
}

int32_t MotionManager::Rotate(std::shared_ptr<RotateParam> rotateParam,
    uint32_t &tokenId, std::string &napiCmdId)
{
    HILOGI("Rotate start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    CHECK_POINTER_RETURN_VALUE(rotateParam, INVALID_PARAMETERS_ERR, "rotateParam");
    if (!CheckRotatePointParam(rotateParam->degree)) {
        HILOGE("The angle exceeds the limit.");
        MechBodyControllerService::GetInstance().NotifyOperationResult(tokenId, napiCmdId, ExecResult::SYSTEM_ERROR);
        return INVALID_PARAMETERS_ERR;
    }
    MechNapiCommandCallbackInfo callbackInfo = {tokenId, napiCmdId};
    if (rotateParam->isRelative) {
        HILOGI("Rotate isRelative.");
        HandelRotateParam(rotateParam, callbackInfo.willLimitChange);
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        AbsolutelyEulerAnglesJudgingLimitLocked(rotateParam->degree);
    }
    RotateParam param = *rotateParam;
    uint8_t taskId = CreateResponseTaskId();
    {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        HILOGD("Insert callback id: %{public}d", taskId);
        seqCallbacks_.insert(std::make_pair(taskId, callbackInfo));
    }
    std::shared_ptr<CommandBase> rotationCmd = ExecuteRotateCommand(param, taskId);
    if (rotationCmd == nullptr) {
        HILOGE("RotationCmd is empty, remove pending callback, taskId: %{public}d", taskId);
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        seqCallbacks_.erase(taskId);
        return INVALID_PARAMETERS_ERR;
    }
    sendAdapter_->SendCommand(rotationCmd);
    PostRotateTimeoutTask(taskId, rotateParam->duration);
    return ERR_OK;
}

void MotionManager::PostRotateTimeoutTask(uint8_t taskId, int32_t durationMs)
{
    auto timeoutFunc = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()), taskId]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        std::unique_lock<std::mutex> lock(sharedThis->seqCallbackMutex_);
        auto it = sharedThis->seqCallbacks_.find(taskId);
        if (it != sharedThis->seqCallbacks_.end()) {
            auto cbInfo = it->second;
            HILOGI("notify rotate timeout. tokenid: %{public}s; napicmdid: %{public}s",
                GetAnonymUint32(cbInfo.tokenId).c_str(), cbInfo.napiCmdId.c_str());
            sharedThis->seqCallbacks_.erase(it);
            lock.unlock();
            MechBodyControllerService::GetInstance().NotifyOperationResult(
                cbInfo.tokenId, cbInfo.napiCmdId, ExecResult::TIMEOUT);
        }
    };

    std::string taskName = EVENT_THREAD_NAME + std::to_string(taskId);
    int64_t timeoutDelayMs = static_cast<int64_t>(durationMs) + RESPONSE_TIMEOUT;
    if (eventHandler_ != nullptr && timeoutDelayMs > 0) {
        eventHandler_->PostTask(timeoutFunc, taskName, timeoutDelayMs);
    }
}

std::shared_ptr<CommandBase> MotionManager::ExecuteRotateCommand(const RotateParam &param, uint8_t taskId)
{
    std::shared_ptr<CommandBase> rotationCmd;
    if (protocolVer_ >= 0x02) {
        RotateToLocationParam rotateToLocationParam = GenerateRotateToLocationParam(param);
        rotateToLocationParam.taskId = taskId;
        rotationCmd = factory.CreateSetMechRotationToLocationCmd(rotateToLocationParam);
    } else {
        RotateParam paramCopy = param;
        paramCopy.taskId = taskId;
        rotationCmd = factory.CreateSetMechRotationCmd(paramCopy);
    }
    if (rotationCmd == nullptr) {
        return nullptr;
    }
    rotationCmd->SetResponseCallback([this, taskId, rotationCmd]() {
        HILOGI("Rotate command completed, taskId=%{public}d", taskId);
        if (protocolVer_ >= 0x02) {
            RotationAxesStatus limitInfo =
                static_cast<NormalSetMechRotationToLocationCmd*>(rotationCmd.get())->GetRotationAxesStatus();
            HILOGI("Rotate callback. limit info: %{public}s", limitInfo.ToString().c_str());
            if (limitInfo.yawLimited != RotationAxisLimited::NOT_LIMITED ||
                limitInfo.rollLimited != RotationAxisLimited::NOT_LIMITED ||
                limitInfo.pitchLimited != RotationAxisLimited::NOT_LIMITED) {
                HILOGI("Rotate callback. Notify limited");
                MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_, limitInfo);
            }
        }
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        auto it = seqCallbacks_.find(taskId);
        if (it != seqCallbacks_.end()) {
            uint8_t cmdResult = 0;
            if (protocolVer_ >= 0x02) {
                cmdResult = static_cast<NormalSetMechRotationToLocationCmd*>(rotationCmd.get())->GetResult();
            } else {
                cmdResult = static_cast<SetMechRotationCmd*>(rotationCmd.get())->GetResult();
            }
            ExecResult result = MapDeviceErrorCodeToExecResult(rotationCmd->GetCmdType(), cmdResult);
            auto cbInfo = it->second;
            seqCallbacks_.erase(it);
            lock.unlock();
            MechBodyControllerService::GetInstance().NotifyOperationResult(
                cbInfo.tokenId, cbInfo.napiCmdId, result);
        }
    });
    return rotationCmd;
}

void MotionManager::HandelRotateParam(std::shared_ptr<RotateParam> &rotateParam, bool &willLimitChange)
{
    if (deviceStatus_ == nullptr) {
        HILOGW("currentPosition is nullptr");
        return;
    }
    if (rotateParam == nullptr) {
        HILOGW("rotateParam is nullptr");
        return;
    }
    EulerAngles currentPosition;
    RotateDegreeLimit limit;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        currentPosition = deviceStatus_->eulerAngles;
        limit = deviceStatus_->rotationLimitWithOffset;
    }
    RotationAxesStatus status;
    {
        std::lock_guard<std::mutex> statusLock(statusMutex_);
        status = status_;
    }
    HILOGI("Limit is: %{public}s; YAW_OFFSET: %{public}f",
        limit.ToString().c_str(), YAW_OFFSET);
    HILOGI("current position: %{public}s", currentPosition.ToString().c_str());
    HILOGI("rotateParam before: %{public}s", rotateParam->ToString().c_str());

    float yawResult = currentPosition.yaw + rotateParam->degree.yaw;
    float rollResult = currentPosition.roll + rotateParam->degree.roll;
    float pitchResult = currentPosition.pitch + rotateParam->degree.pitch;
    HILOGI("yawResult = %{public}f; rollResult = %{public}f; pitchResult = %{public}f;",
        yawResult, rollResult, pitchResult);
    {
        // Check*Degree read/write status_: serialize with statusMutex_ (dedicated lock to
        // avoid deviceStatusMutex_ re-entry and lock-order coupling).
        std::lock_guard<std::mutex> statusLock(statusMutex_);
        CheckYawDegree(rotateParam, limit, yawResult);

        CheckRollDegree(rotateParam, limit, rollResult);

        CheckPitchDegree(rotateParam, limit, pitchResult);

        HILOGI("rotateParam after: %{public}s", rotateParam->ToString().c_str());
        if (status.yawLimited != status_.yawLimited || status.rollLimited != status_.rollLimited ||
            status.pitchLimited != status_.pitchLimited) {
            HILOGI("limit state changed.");
            willLimitChange = true;
        }
    }
}

void MotionManager::CheckYawDegree(std::shared_ptr<RotateParam> &rotateParam, const RotateDegreeLimit &limit,
    float yawResult)
{
    if (rotateParam == nullptr) {
        HILOGW("rotateParam is nullptr");
        return;
    }
    yawResult += rotateParam->degree.yaw > 0 ? YAW_OFFSET : -YAW_OFFSET;
    bool flag = yawResult < NO_LIMIT_MIN;
    while (flag) {
        yawResult += DEGREE_CIRCLED_MAX;
        flag = yawResult < NO_LIMIT_MIN;
    }
    flag = yawResult > NO_LIMIT_MAX;
    while (flag) {
        yawResult -= DEGREE_CIRCLED_MAX;
        flag = yawResult > NO_LIMIT_MAX;
    }
    if (IsLimited(limit.negMax.yaw, limit.posMax.yaw, yawResult)) {
        if (rotateParam->degree.yaw > 0) {
            rotateParam->degree.yaw -= (yawResult - limit.posMax.yaw);
            status_.yawLimited = RotationAxisLimited::POS_LIMITED;
        } else {
            rotateParam->degree.yaw -= (yawResult - limit.negMax.yaw);
            status_.yawLimited = RotationAxisLimited::NEG_LIMITED;
        }
    } else {
        status_.yawLimited = RotationAxisLimited::NOT_LIMITED;
    }
}

void MotionManager::CheckRollDegree(std::shared_ptr<RotateParam> &rotateParam, const RotateDegreeLimit &limit,
    float rollResult)
{
    if (rotateParam == nullptr) {
        HILOGW("rotateParam is nullptr");
        return;
    }
    bool flag = rollResult < NO_LIMIT_MIN;
    while (flag) {
        rollResult += DEGREE_CIRCLED_MAX;
        flag = rollResult < NO_LIMIT_MIN;
    }
    flag = rollResult > NO_LIMIT_MAX;
    while (flag) {
        rollResult -= DEGREE_CIRCLED_MAX;
        flag = rollResult > NO_LIMIT_MAX;
    }
    if (IsLimited(limit.negMax.roll, limit.posMax.roll, rollResult)) {
        if (rotateParam->degree.roll > 0) {
            rotateParam->degree.roll -= (rollResult - limit.posMax.roll);
            status_.rollLimited = RotationAxisLimited::POS_LIMITED;
        } else {
            rotateParam->degree.roll -= (rollResult - limit.negMax.roll);
            status_.rollLimited = RotationAxisLimited::NEG_LIMITED;
        }
    } else {
        status_.rollLimited = RotationAxisLimited::NOT_LIMITED;
    }
}

void MotionManager::CheckPitchDegree(std::shared_ptr<RotateParam> &rotateParam, const RotateDegreeLimit &limit,
    float pitchResult)
{
    if (rotateParam == nullptr) {
        HILOGW("rotateParam is nullptr");
        return;
    }
    bool flag = pitchResult < NO_LIMIT_MIN;
    while (flag) {
        pitchResult += DEGREE_CIRCLED_MAX;
        flag = pitchResult < NO_LIMIT_MIN;
    }
    flag = pitchResult > NO_LIMIT_MAX;
    while (flag) {
        pitchResult -= DEGREE_CIRCLED_MAX;
        flag = pitchResult > NO_LIMIT_MAX;
    }
    if (IsLimited(limit.negMax.pitch, limit.posMax.pitch, pitchResult)) {
        if (rotateParam->degree.pitch > 0) {
            rotateParam->degree.pitch -= (pitchResult - limit.posMax.pitch);
            status_.pitchLimited = RotationAxisLimited::POS_LIMITED;
        } else {
            rotateParam->degree.pitch -= (pitchResult - limit.negMax.pitch);
            status_.pitchLimited = RotationAxisLimited::NEG_LIMITED;
        }
    } else {
        status_.pitchLimited = RotationAxisLimited::NOT_LIMITED;
    }
}

int32_t MotionManager::CheckWheelSpeedLimit(const std::vector<RotateParam> &rotateParams)
{
    float maxSpeed;
    float minSpeed;
    float maxRotationSpeed;
    {
        std::lock_guard<std::mutex> lock(wheelCapabilityInfoMutex_);
        maxSpeed = wheelCapabilityInfo_.maxForwardSpeed;
        minSpeed = 0 - wheelCapabilityInfo_.maxForwardSpeed;
        maxRotationSpeed = wheelCapabilityInfo_.maxRotationSpeed;
    }
    for (const auto &param : rotateParams) {
        if (param.forwardSpeed > maxSpeed) {
            HILOGW("ForwardSpeed: %{public}d, maximum forwardSpeed:%{public}d",
                param.forwardSpeed,
                static_cast<int16_t>(maxSpeed));
            return WHEEL_SPEED_EXCEED_LIMIT;
        } else if (param.forwardSpeed < minSpeed) {
            HILOGW("ForwardSpeed: %{public}d, minimum forwardSpeed:%{public}d",
                param.forwardSpeed,
                static_cast<int16_t>(minSpeed));
            return WHEEL_SPEED_EXCEED_LIMIT;
        } else if (!std::isfinite(param.turningSpeed) || param.turningSpeed > maxRotationSpeed ||
            param.turningSpeed < -maxRotationSpeed) {
            HILOGW("TurningSpeed: %{public}f, maximum turningSpeed: %{public}f",
                param.turningSpeed, maxRotationSpeed);
            return WHEEL_SPEED_EXCEED_LIMIT;
        }
    }
    return ERR_OK;
}

std::vector<RotateParam> MotionManager::ConvertMoveParamsToRotateParams(const std::shared_ptr<MoveParams> &moveParams)
{
    std::vector<RotateParam> result;
    bool hasDistance = (moveParams->distance != 0);
    bool hasAngle = (moveParams->angle != 0);

    if (!hasDistance && !hasAngle) {
        return result;
    }

    if (moveParams->mode == MarchingMode::TURN_THEN_MOVE) {
        // 转弯阶段
        if (hasAngle) {
            uint64_t angleTimeMs = static_cast<uint64_t>(std::abs(moveParams->angle) * 1000 / ANGLE_SPEED_DEFAULT);
            uint16_t angleTime = SafeMsToUint16(angleTimeMs);
            int16_t turnSpeed = GetFinalSpeed(std::signbit(moveParams->angle), ANGLE_SPEED_DEFAULT);
            result.emplace_back(angleTime, 0, turnSpeed);
        }
        // 移动阶段
        if (hasDistance) {
            auto speedIt = DISTANCE_SPEED_MAP.find(moveParams->speedGear);
            if (speedIt == DISTANCE_SPEED_MAP.end()) {
                HILOGE("Invalid speedGear: %{public}d", static_cast<int32_t>(moveParams->speedGear));
                return result;
            }
            int16_t speed = speedIt->second;
            uint64_t distanceTimeMs = DistanceToMs(moveParams->distance, speed);
            uint16_t distanceTime = SafeMsToUint16(distanceTimeMs);
            int16_t forwardSpeed = GetFinalSpeed(std::signbit(moveParams->distance), speed);
            result.emplace_back(distanceTime, forwardSpeed, 0);
        }
    } else if (hasDistance != 0) {
        // 同时移动和转弯
        auto speedIt = DISTANCE_SPEED_MAP.find(moveParams->speedGear);
        if (speedIt == DISTANCE_SPEED_MAP.end()) {
            HILOGE("Invalid speedGear: %{public}d", static_cast<int32_t>(moveParams->speedGear));
            return result;
        }
        int16_t speed = speedIt->second;
        uint64_t moveTimeMs = DistanceToMs(moveParams->distance, speed);
        uint16_t moveTime = SafeMsToUint16(moveTimeMs);
        int16_t forwardSpeed = GetFinalSpeed(std::signbit(moveParams->distance), speed);
        float turningSpeed = 0.0f;
        if (hasAngle) {
            if (moveTime == 0) {
                HILOGE("Invalid move time: distance %{public}d, speed %{public}d",
                    moveParams->distance, speed);
                return result;
            }
            // 转弯速度（度/秒）= 角度（度） / 时间（秒）
            turningSpeed = moveParams->angle / (moveTime / 1000.0f);
        }
        result.emplace_back(moveTime, forwardSpeed, turningSpeed);
    } else {
        // 仅转弯
        uint64_t moveTimeMs = static_cast<uint64_t>(std::abs(moveParams->angle) * 1000 / ANGLE_SPEED_DEFAULT);
        uint16_t moveTime = SafeMsToUint16(moveTimeMs);
        int16_t turnSpeed = GetFinalSpeed(std::signbit(moveParams->angle), ANGLE_SPEED_DEFAULT);
        result.emplace_back(moveTime, 0, turnSpeed);
    }
    return result;
}
std::vector<RotateParam> MotionManager::ConvertSpeedParamsToRotateParams(
    const std::shared_ptr<SpeedParams> &speedParams, int32_t moveDurationMs)
{
    std::vector<RotateParam> result;
    if (!speedParams) {
        return result;
    }
    bool hasSpeed = (speedParams->speed != 0);
    bool hasAngle = (speedParams->angle != 0);
    if (!hasSpeed && !hasAngle) {
        return result;
    }
    uint16_t moveTime = SafeMsToUint16(moveDurationMs);

    if (!hasSpeed) {
        // 仅转动
        uint64_t turnTimeMs = static_cast<uint64_t>(std::abs(speedParams->angle) * 1000 / ANGLE_SPEED_DEFAULT);
        uint16_t turnTime = SafeMsToUint16(turnTimeMs);
        int16_t turnSpeed = GetFinalSpeed(std::signbit(speedParams->angle), ANGLE_SPEED_DEFAULT);
        result.emplace_back(turnTime, 0, turnSpeed);
    } else if (!hasAngle) {
        // 仅移动
        result.emplace_back(moveTime, speedParams->speed, 0);
    } else {
        // 同时有移动和转动
        uint64_t turnTimeMs = static_cast<uint64_t>(std::abs(speedParams->angle) * 1000 / ANGLE_SPEED_DEFAULT);
        uint16_t turnTime = SafeMsToUint16(turnTimeMs);

        if (speedParams->mode == MarchingMode::TURN_THEN_MOVE) {
            // 顺序执行：先转后移
            int16_t turnSpeed = GetFinalSpeed(std::signbit(speedParams->angle), ANGLE_SPEED_DEFAULT);
            result.emplace_back(turnTime, 0, turnSpeed);
            result.emplace_back(moveTime, speedParams->speed, 0);
        } else {
            if (moveTime == 0) {
                HILOGE("Invalid move duration: %{public}d", moveDurationMs);
                return result;
            }
            float turningSpeed = speedParams->angle / (moveTime / 1000.0f);
            result.emplace_back(moveTime, speedParams->speed, turningSpeed);
        }
    }
    return result;
}

int32_t MotionManager::SendRotateCommand(
    uint32_t tokenId, std::string &napiCmdId, const std::vector<RotateParam> &rotateParams)
{
    CHECK_POINTER_RETURN_VALUE(sendAdapter_, INVALID_PARAMETERS_ERR, "sendAdapter_");
    if (rotateParams.empty()) {
        HILOGI("No move parameters, command completed immediately.");
        MechBodyControllerService::GetInstance().NotifyOperationResult(tokenId, napiCmdId, ExecResult::COMPLETED);
        return ERR_OK;
    }
    for (size_t i = 0; i < rotateParams.size(); ++i) {
        const auto &rp = rotateParams[i];
        HILOGI("rotateParams[%{public}zu]: duration=%{public}d, forwardSpeed=%{public}d, turningSpeed=%{public}f",
            i, rp.duration, rp.forwardSpeed, rp.turningSpeed);
    }
    uint8_t responseTaskId = CreateResponseTaskId();
    MechNapiCommandCallbackInfo callbackInfo = {tokenId, napiCmdId};
    {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        seqCallbacks_.insert({responseTaskId, callbackInfo});
    }
    int64_t totalDuration = 0;
    for (const auto &p : rotateParams) totalDuration += p.duration;
    uint16_t rotateTaskId = CreateRotateTaskId();
    SendRotateCommandImpl(responseTaskId, rotateTaskId, rotateParams);

    auto timeoutFunc = [this, responseTaskId]() {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        auto it = seqCallbacks_.find(responseTaskId);
        if (it != seqCallbacks_.end()) {
            auto cbInfo = it->second;
            seqCallbacks_.erase(it);
            lock.unlock();
            MechBodyControllerService::GetInstance().NotifyOperationResult(
                cbInfo.tokenId, cbInfo.napiCmdId, ExecResult::TIMEOUT);
        }
    };
    std::string taskName = EVENT_THREAD_NAME + std::to_string(responseTaskId);
    int64_t timeoutDelayMs = totalDuration + RESPONSE_TIMEOUT;
    if (eventHandler_ && timeoutDelayMs > 0) {
        eventHandler_->PostTask(timeoutFunc, taskName, timeoutDelayMs);
    }
    return ERR_OK;
}

void MotionManager::SendRotateCommandImpl(
    uint8_t responseTaskId, uint16_t rotateTaskId, const std::vector<RotateParam> &rotateParams)
{
    if (rotateParams.size() == 1) {
        const auto &rp = rotateParams[0];
        RotateToBaseParam baseParam(rotateTaskId,
                                     static_cast<uint16_t>(std::clamp(rp.duration, 0, UINT16_MAX)),
                                     rp.forwardSpeed,
                                     rp.turningSpeed);
        auto cmd = factory.CreateWheelSetMechRotationToBaseCmd(baseParam);
        cmd->SetResponseCallback([cmd, this, responseTaskId]() {
            HILOGI("RotationToBase end.");
            std::unique_lock<std::mutex> lock(seqCallbackMutex_);
            auto it = seqCallbacks_.find(responseTaskId);
            if (it != seqCallbacks_.end()) {
                ExecResult result = MapDeviceErrorCodeToExecResult(cmd->GetCmdType(), cmd->GetResult());
                auto cbInfo = it->second;
                seqCallbacks_.erase(it);
                lock.unlock();
                MechBodyControllerService::GetInstance().NotifyOperationResult(
                    cbInfo.tokenId, cbInfo.napiCmdId, result);
            }
        });
        sendAdapter_->SendCommand(cmd);
    } else {
        auto cmd = factory.CreateSetWheelMechRotationTraceCmd(rotateTaskId, rotateParams);
        cmd->SetResponseCallback([cmd, this, responseTaskId]() {
            HILOGI("RotationTrace end.");
            std::unique_lock<std::mutex> lock(seqCallbackMutex_);
            auto it = seqCallbacks_.find(responseTaskId);
            if (it != seqCallbacks_.end()) {
                ExecResult result = MapDeviceErrorCodeToExecResult(cmd->GetCmdType(), cmd->GetResult());
                auto cbInfo = it->second;
                seqCallbacks_.erase(it);
                lock.unlock();
                MechBodyControllerService::GetInstance().NotifyOperationResult(
                    cbInfo.tokenId, cbInfo.napiCmdId, result);
            }
        });
        sendAdapter_->SendCommand(cmd);
    }
}

int32_t MotionManager::Move(uint32_t tokenId, std::string &napiCmdId, const std::shared_ptr<MoveParams> &moveParams)
{
    HILOGI("Move start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    CHECK_POINTER_RETURN_VALUE(moveParams, INVALID_PARAMETERS_ERR, "moveParams");
    std::vector<RotateParam> rotateParams = ConvertMoveParamsToRotateParams(moveParams);
    if (rotateParams.empty() && (moveParams->distance != 0 || moveParams->angle != 0)) {
        HILOGE("Convert move params failed, no rotate command generated.");
        return INVALID_PARAMETERS_ERR;
    }
    int32_t ret = CheckWheelSpeedLimit(rotateParams);
    if (ret != ERR_OK) {
        return ret;
    }
    return SendRotateCommand(tokenId, napiCmdId, rotateParams);
}

int32_t MotionManager::MoveBySpeed(
    uint32_t tokenId, std::string &napiCmdId, uint16_t duration, const std::shared_ptr<SpeedParams> &speedParams)
{
    HILOGI("MoveBySpeed start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    CHECK_POINTER_RETURN_VALUE(speedParams, INVALID_PARAMETERS_ERR, "MoveBySpeedParam");
    std::vector<RotateParam> rotateParams = ConvertSpeedParamsToRotateParams(speedParams, duration);
    if (rotateParams.empty() && (speedParams->speed != 0 || speedParams->angle != 0)) {
        HILOGE("Convert speed params failed, no rotate command generated.");
        return INVALID_PARAMETERS_ERR;
    }
    int32_t ret = CheckWheelSpeedLimit(rotateParams);
    if (ret != ERR_OK) {
        return ret;
    }
    uint16_t maxWheelCtrlTime;
    {
        std::lock_guard<std::mutex> lock(wheelCapabilityInfoMutex_);
        maxWheelCtrlTime = wheelCapabilityInfo_.maxWheelCtrlTime;
    }
    if (maxWheelCtrlTime != 0 && duration > maxWheelCtrlTime) {
        HILOGW("Duration: %{public}u, maximum wheelCtrlTime: %{public}u",
            duration, maxWheelCtrlTime);
        return WHEEL_SPEED_EXCEED_LIMIT;
    }
    return SendRotateCommand(tokenId, napiCmdId, rotateParams);
}

int32_t MotionManager::TurnBySpeed(uint32_t tokenId, std::string &napiCmdId, float angleSpeed, uint16_t duration)
{
    HILOGI("TurnBySpeed start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    std::vector<RotateParam> rotateParams;
    rotateParams.emplace_back(duration, 0, angleSpeed);
    int32_t ret = CheckWheelSpeedLimit(rotateParams);
    if (ret != ERR_OK) {
        return ret;
    }
    uint16_t maxWheelCtrlTime;
    {
        std::lock_guard<std::mutex> lock(wheelCapabilityInfoMutex_);
        maxWheelCtrlTime = wheelCapabilityInfo_.maxWheelCtrlTime;
    }
    if (maxWheelCtrlTime != 0 && duration > maxWheelCtrlTime) {
        HILOGW("Duration: %{public}u, maximum wheelCtrlTime: %{public}u",
            duration, maxWheelCtrlTime);
        return WHEEL_SPEED_EXCEED_LIMIT;
    }
    return SendRotateCommand(tokenId, napiCmdId, rotateParams);
}

int32_t MotionManager::DoAction(uint32_t tokenId, std::string &napiCmdId, ActionType actionType)
{
    HILOGI("DoAction start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    bool isSupport = false;
    int32_t supportResult = IsSupportAction(tokenId, actionType, isSupport);
    if (supportResult != ERR_OK || !isSupport) {
        HILOGE("DoAction not supported, actionType: %{public}d, isSupport: %{public}d", actionType, isSupport);
        return DEVICE_NOT_SUPPORTED;
    }
    auto command = CreateDoActionCommand(actionType);
    CHECK_POINTER_RETURN_VALUE(command, INVALID_PARAMETERS_ERR, "command is empty.");
    uint8_t taskId = CreateResponseTaskId();

    bool needRestoreTracking = false;
    if (isSupportMoveCapability(actionType) && !isNeedSendTrackingData(actionType)) {
        bool trackingEnabled = false;
        GetMechCameraTrackingEnabled(trackingEnabled);
        if (trackingEnabled) {
            HILOGI("Disable camera tracking before DoAction, taskId=%{public}d", taskId);
            needRestoreTracking = true;
            needSendTrackingData_ = false;
        }
    }

    {
        std::unique_lock<std::mutex> lock(activeTaskIdMutex_);
        activeDoActionTaskId_ = taskId;
        HILOGI("Set activeDoActionTaskId_ to %{public}d", activeDoActionTaskId_);
    }

    RegisterDoActionCallback(taskId, tokenId, napiCmdId, actionType, command, needRestoreTracking);
    sendAdapter_->SendCommand(command);
    CreateDoActionTimeoutCallback(taskId, needRestoreTracking);
    return ERR_OK;
}

std::shared_ptr<CommandBase> MotionManager::CreateDoActionCommand(ActionType actionType)
{
    std::shared_ptr<CommandBase> command;
    if (actionType == ActionType::LANDSCAPE_PORTRAIT_SWITCH) {
        HILOGI("actionType is LANDSCAPE_PORTRAIT_SWITCH, protocolVer_: 0x%{public}x", protocolVer_);
        if (protocolVer_ == 0x01) {
            command = factory.CreateSetMechMotionControlCmd01(ControlCommand::GO_CENTER);
        } else if (protocolVer_ >= 0x02) {
            command = factory.CreateSetMechMotionControlCmd(ControlCommand::HORIZONTALLY_SWITCH);
        } else {
            command = factory.CreateWheelSetMechSceneControlCmd(actionType);
        }
    } else {
        switch (actionType) {
            case ActionType::HEAD_UP:
                command = CreateHeadUpCmd();
                break;
            case ActionType::HEAD_DOWN:
                command = CreateHeadDownCmd();
                break;
            case ActionType::NOD:
                command = CreateNodCmd();
                break;
            case ActionType::HEAD_SHAKE:
                command = CreateHeadShakeCmd();
                break;
            case ActionType::HEAD_TURN_TO_BASE:
                if (protocolVer_ == 0x01) {
                    command = factory.CreateSetMechMotionControlCmd01(ControlCommand::HEAD_TURN_TO_BASE);
                } else {
                    command = factory.CreateSetMechMotionControlCmd(ControlCommand::GO_CENTER);
                }
                break;
            case ActionType::BASE_TURN_TO_HEAD:
                command = factory.CreateWheelSetMechMotionControlCmd(ControlCommand::GO_CENTER);
                break;
            default:
                command = factory.CreateWheelSetMechSceneControlCmd(actionType);
                break;
        }
    }
    return command;
}

std::shared_ptr<CommandBase> MotionManager::CreateHeadUpCmd()
{
    HILOGI("called, action HEAD_UP");
    EulerAngles currentPosition;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        currentPosition = deviceStatus_->eulerAngles;
    }
    std::shared_ptr<RotateBySpeedParam> param = std::make_shared<RotateBySpeedParam>();
    param->speed.yawSpeed = 0;
    param->speed.rollSpeed = 0;
    param->speed.pitchSpeed = -0.17f;
    param->duration = DO_ACTION_TIME_USED;
    param->taskId = CreateRotateTaskId();
    std::shared_ptr<CommandBase> rotationCmd = factory.CreateSetMechRotationBySpeedCmd(*param);
    return rotationCmd;
}

std::shared_ptr<CommandBase> MotionManager::CreateHeadDownCmd()
{
    HILOGI("called, action HEAD_DOWN.");
    std::shared_ptr<RotateBySpeedParam> param = std::make_shared<RotateBySpeedParam>();
    param->speed.yawSpeed = 0;
    param->speed.rollSpeed = 0;
    param->speed.pitchSpeed = 0.17f;
    param->duration = DO_ACTION_TIME_USED;
    param->taskId = CreateRotateTaskId();
    std::shared_ptr<CommandBase> rotationCmd = factory.CreateSetMechRotationBySpeedCmd(*param);
    return rotationCmd;
}

std::shared_ptr<CommandBase> MotionManager::CreateNodCmd()
{
    HILOGI("called, action NOD.");
    std::vector<RotateParam> trace;
    std::shared_ptr<CommonSetMechRotationTraceCmd> setMechRotationTraceCmd = nullptr;
    uint16_t taskId = CreateRotateTaskId();
    EulerAngles currentPosition;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        currentPosition = deviceStatus_->eulerAngles;
    }
    for (auto action : NOD_TWICE_ACTIONS) {
        action.degree.yaw += currentPosition.yaw;
        HILOGI("current position: %{public}s", currentPosition.ToString().c_str());
        HILOGI("param after: %{public}s", action.ToString().c_str());
        trace.push_back(action);
    }
    setMechRotationTraceCmd = factory.CreateSetMechRotationTraceCmd(taskId, trace);
    return setMechRotationTraceCmd;
}

std::shared_ptr<CommandBase> MotionManager::CreateHeadShakeCmd()
{
    HILOGI("called, action HEAD_SHAKE");
    std::vector<RotateParam> trace;
    std::shared_ptr<CommonSetMechRotationTraceCmd> setMechRotationTraceCmd = nullptr;
    uint16_t taskId = CreateRotateTaskId();
    EulerAngles currentPosition;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        currentPosition = deviceStatus_->eulerAngles;
    }
    for (auto action : HEAD_SHAKE_TWICE_ACTIONS) {
        action.degree.pitch += currentPosition.pitch;
        action.degree.yaw += currentPosition.yaw;
        HILOGI("current position: %{public}s", currentPosition.ToString().c_str());
        HILOGI("param after: %{public}s", action.ToString().c_str());
        trace.push_back(action);
    }
    setMechRotationTraceCmd = factory.CreateSetMechRotationTraceCmd(taskId, trace);
    return setMechRotationTraceCmd;
}

void MotionManager::RegisterDoActionCallback(uint8_t taskId, uint32_t tokenId, std::string &napiCmdId,
    ActionType actionType, std::shared_ptr<CommandBase> command, bool needRestoreTracking)
{
    MechNapiCommandCallbackInfo callbackInfo = {tokenId, napiCmdId};
    callbackInfo.needRestoreTracking = needRestoreTracking;
    {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        seqCallbacks_.insert({taskId, callbackInfo});
    }
    command->SetResponseCallback([weakThis = std::weak_ptr<MotionManager>(shared_from_this()),
        taskId, command, actionType]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            HILOGW("MotionManager already destroyed, skip DoAction response, taskId=%{public}d", taskId);
            return;
        }
        sharedThis->HandleDoActionResponse(taskId, actionType, command);
    });
}

void MotionManager::NotifyRotationLimitChange(const RotationAxesStatus& limitInfo)
{
    HILOGI("limit info: %{public}s", limitInfo.ToString().c_str());
    if (limitInfo.yawLimited == RotationAxisLimited::NOT_LIMITED &&
        limitInfo.rollLimited == RotationAxisLimited::NOT_LIMITED &&
        limitInfo.pitchLimited == RotationAxisLimited::NOT_LIMITED) {
        return;
    }
    HILOGI("Notify limited");
    MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_, limitInfo);
}

void MotionManager::HandleDoActionResponse(uint8_t taskId, ActionType actionType,
    std::shared_ptr<CommandBase> command)
{
    HILOGI("DoAction end, taskId=%{public}d", taskId);
    if (command == nullptr) {
        HILOGE("command is nullptr, taskId=%{public}d", taskId);
        return;
    }
    std::unique_lock<std::mutex> lock(seqCallbackMutex_);
    auto it = seqCallbacks_.find(taskId);
    if (it == seqCallbacks_.end()) {
        return;
    }

    ExecResult result;
    if (actionType == ActionType::LANDSCAPE_PORTRAIT_SWITCH &&
        (protocolVer_ == 0x01 || protocolVer_ >= 0x02)) {
        result = ExtractMotionControlResult(command);
    } else if (actionType == ActionType::NOD || actionType == ActionType::HEAD_SHAKE) {
        result = ExtractRotationTraceResult(command);
    } else if (actionType == ActionType::HEAD_UP || actionType == ActionType::HEAD_DOWN) {
        result = ExtractRotationBySpeedResult(command);
    } else if (actionType == ActionType::HEAD_TURN_TO_BASE) {
        result = ExtractMotionControlResult(command);
    } else if (actionType == ActionType::BASE_TURN_TO_HEAD) {
        auto cmd = static_cast<WheelSetMechMotionControlCmd *>(command.get());
        result = MapDeviceErrorCodeToExecResult(cmd->GetCmdType(), cmd->GetResult());
    } else {
        uint16_t cmdType = command->GetCmdType();
        uint16_t wheelCmdType = (static_cast<uint16_t>(WheelSetMechSceneControlCmd::CMD_SET) << BIT_OFFSET_8) |
            static_cast<uint16_t>(WheelSetMechSceneControlCmd::CMD_ID);
        if (cmdType != wheelCmdType) {
            HILOGE("DoAction response command type mismatch, cmdType: 0x%{public}x", cmdType);
            result = ExecResult::SYSTEM_ERROR;
        } else {
            auto wheelCmd = static_cast<WheelSetMechSceneControlCmd *>(command.get());
            result = MapDeviceErrorCodeToExecResult(cmdType, wheelCmd->GetResult());
        }
    }
    auto cbInfo = it->second;
    seqCallbacks_.erase(it);
    lock.unlock();
    if (StartRestoreTrackingIfNeeded(taskId, actionType, cbInfo.needRestoreTracking)) {
        StartTrackingRestoreMonitor(taskId);
    }
    MechBodyControllerService::GetInstance().NotifyOperationResult(
        cbInfo.tokenId, cbInfo.napiCmdId, result);
}

bool MotionManager::StartRestoreTrackingIfNeeded(uint8_t taskId, ActionType actionType, bool needRestoreTracking)
{
    std::unique_lock<std::mutex> lock(activeTaskIdMutex_);
    if (taskId != activeDoActionTaskId_ || !needRestoreTracking) {
        return false;
    }
    // 先将头部物理性地移回中心位置，否则0x222跟踪框架会中断正在进行的GO_CENTER动作
    if (actionType == ActionType::HEAD_TURN_TO_BASE &&
        deviceBaseInfo_.devType == static_cast<uint8_t>(MechType::WHEEL_BASE)) {
        HILOGI("Wheel GO_CENTER acked, wait head back to center before restore tracking. taskId=%{public}d",
            taskId);
        return true;
    }
    HILOGI("Restore tracking after DoAction. activeDoActionTaskId_ %{public}d", activeDoActionTaskId_);
    needSendTrackingData_ = true;
    return false;
}

void MotionManager::StartTrackingRestoreMonitor(uint8_t taskId)
{
    {
        std::unique_lock<std::mutex> lock(activeTaskIdMutex_);
        wheelCenterRestoreActive_ = true;
        wheelCenterRestoreTaskId_ = taskId;
    }
    int64_t deadline = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count()) + CENTER_MAX_WAIT_INTERVAL;
    HILOGI("StartTrackingRestoreMonitor taskId=%{public}d, deadline=%{public}" PRId64, taskId, deadline);
    if (!eventHandler_) {
        HILOGE("eventHandler_ is null, restore tracking directly, taskId=%{public}d", taskId);
        needSendTrackingData_ = true;
        std::unique_lock<std::mutex> lock(activeTaskIdMutex_);
        wheelCenterRestoreActive_ = false;
        return;
    }
    CheckTrackingRestoreCondition(taskId, deadline);
}

void MotionManager::CheckTrackingRestoreCondition(uint8_t taskId, int64_t deadline)
{
    // Called on eventHandler_ thread; guard with weak_ptr in posted task.
    EulerAngles cur;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        cur = deviceStatus_->eulerAngles;
    }
    int64_t now = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
    bool centered = std::abs(cur.yaw) <= CENTER_ANGLE_TOLERANCE &&
        std::abs(cur.pitch) <= CENTER_ANGLE_TOLERANCE;
    bool expired = now >= deadline;
    if (!centered && !expired) {
        if (!eventHandler_) {
            HILOGE("eventHandler_ is null, stop center restore monitor, taskId=%{public}d", taskId);
            return;
        }
        auto monitorTask = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()),
            taskId, deadline]() {
            auto sharedThis = weakThis.lock();
            if (!sharedThis) {
                return;
            }
            sharedThis->CheckTrackingRestoreCondition(taskId, deadline);
        };
        std::string taskName = EVENT_THREAD_NAME + "_CenterRestore" + std::to_string(taskId);
        eventHandler_->PostTask(monitorTask, taskName, CENTER_MONITOR_INTERVAL);
        return;
    }
    {
        std::unique_lock<std::mutex> lock(activeTaskIdMutex_);
        if (!wheelCenterRestoreActive_ || wheelCenterRestoreTaskId_ != taskId) {
            return; // superseded by a newer DoAction
        }
        wheelCenterRestoreActive_ = false;
    }
    needSendTrackingData_ = true;
    HILOGI("Head back to center (%{public}d), restore tracking, taskId=%{public}d",
        static_cast<int>(centered), taskId);
}

ExecResult MotionManager::ExtractMotionControlResult(std::shared_ptr<CommandBase> command)
{
    if (!command) {
        HILOGE("command is nullptr");
        return ExecResult::SYSTEM_ERROR;
    }
    uint8_t cmdResult = 0;
    CommandBase* motionCmd = nullptr;
    if (protocolVer_ == 0x01) {
        auto cmd = static_cast<SetMechMotionControlCmd *>(command.get());
        motionCmd = cmd;
        cmdResult = cmd->GetResult();
    } else {
        auto cmd = static_cast<NormalSetMechMotionControlCmd *>(command.get());
        motionCmd = cmd;
        cmdResult = cmd->GetResult();
    }
    {
        std::lock_guard<std::mutex> lock(controlInfoMutex_);
        controlInfo_.landScapePortrait++;
    }
    return MapDeviceErrorCodeToExecResult(motionCmd->GetCmdType(), cmdResult);
}

ExecResult MotionManager::ExtractRotationTraceResult(std::shared_ptr<CommandBase> command)
{
    if (!command) {
        HILOGE("command is nullptr");
        return ExecResult::SYSTEM_ERROR;
    }
    uint8_t cmdResult = 0;
    CommandBase* motionCmd = nullptr;
    if (protocolVer_ >= 0x02) {
        auto cmd = static_cast<NormalSetMechRotationTraceCmd *>(command.get());
        motionCmd = cmd;
        cmdResult = cmd->GetResult();
    } else {
        auto cmd = static_cast<SetMechRotationTraceCmd *>(command.get());
        motionCmd = cmd;
        cmdResult = cmd->GetResult();
    }
    return MapDeviceErrorCodeToExecResult(motionCmd->GetCmdType(), cmdResult);
}

ExecResult MotionManager::ExtractRotationBySpeedResult(std::shared_ptr<CommandBase> command)
{
    if (!command) {
        HILOGE("command is nullptr");
        return ExecResult::SYSTEM_ERROR;
    }
    uint8_t cmdResult = 0;
    CommandBase* motionCmd = nullptr;
    if (protocolVer_ >= 0x02) {
        auto cmd = static_cast<NormalSetMechRotationBySpeedCmd *>(command.get());
        motionCmd = cmd;
        cmdResult = cmd->GetResult();
    } else {
        auto cmd = static_cast<SetMechRotationBySpeedCmd *>(command.get());
        motionCmd = cmd;
        cmdResult = cmd->GetResult();
    }
    return MapDeviceErrorCodeToExecResult(motionCmd->GetCmdType(), cmdResult);
}

void MotionManager::CreateDoActionTimeoutCallback(uint8_t taskId, bool needRestoreTracking)
{
    auto timeoutFunc = [weakThis = std::weak_ptr<MotionManager>(shared_from_this()),
        taskId, needRestoreTracking]() {
        auto sharedThis = weakThis.lock();
        if (!sharedThis) {
            return;
        }
        std::unique_lock<std::mutex> lock(sharedThis->seqCallbackMutex_);
        auto it = sharedThis->seqCallbacks_.find(taskId);
        if (it != sharedThis->seqCallbacks_.end()) {
            auto cbInfo = it->second;
            sharedThis->seqCallbacks_.erase(it);
            lock.unlock();

            {
                std::unique_lock<std::mutex> lock(sharedThis->activeTaskIdMutex_);
                if (taskId == sharedThis->activeDoActionTaskId_ && cbInfo.needRestoreTracking) {
                    HILOGI("Restore camera tracking after DoAction timeout. activeDoActionTaskId_ %{public}d",
                        sharedThis->activeDoActionTaskId_);
                    sharedThis->needSendTrackingData_ = true;
                }
            }
            MechBodyControllerService::GetInstance().NotifyOperationResult(
                cbInfo.tokenId, cbInfo.napiCmdId, ExecResult::TIMEOUT);
        }
    };
    std::string taskName = EVENT_THREAD_NAME + std::to_string(taskId);
    if (eventHandler_) eventHandler_->PostTask(timeoutFunc, taskName, RESPONSE_TIMEOUT);
}

void MotionManager::MechkitFaultInfoReport(const RotateBySpeedParam& rotateSpeedParam)
{
    std::lock_guard<std::mutex> lock(controlInfoMutex_);
    if (rotateSpeedParam.speed.yawSpeed == DEGREE_CIRCLED_MIN ||
        rotateSpeedParam.speed.yawSpeed == DEGREE_CIRCLED_MAX) {
        controlInfo_.fastRotation++;
    } else if (rotateSpeedParam.speed.yawSpeed < 0) {
        controlInfo_.turnLeft++;
    } else if (rotateSpeedParam.speed.yawSpeed > 0) {
        controlInfo_.turnRight++;
    } else if (rotateSpeedParam.speed.pitchSpeed < 0) {
        controlInfo_.upWard++;
    } else if (rotateSpeedParam.speed.pitchSpeed > 0) {
        controlInfo_.downWard++;
    }
}

int32_t MotionManager::RotateBySpeed(std::shared_ptr<RotateBySpeedParam> rotateSpeedParam,
    uint32_t &tokenId, std::string &napiCmdId)
{
    HILOGI("Rotate by speed start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    CHECK_POINTER_RETURN_VALUE(rotateSpeedParam, INVALID_PARAMETERS_ERR, "rotateSpeedParam");
    MechkitFaultInfoReport(*rotateSpeedParam);
    if (protocolVer_ == 0x01) {
        return RotateBySpeedV1(rotateSpeedParam, tokenId, napiCmdId);
    } else {
        return RotateBySpeedV2(rotateSpeedParam, tokenId, napiCmdId);
    }
}

int32_t MotionManager::RotateBySpeedV1(std::shared_ptr<RotateBySpeedParam> rotateSpeedParam,
                                       uint32_t tokenId, std::string napiCmdId)
{
    MechNapiCommandCallbackInfo callbackInfo = {tokenId, napiCmdId};
    rotateSpeedParam->taskId = CreateRotateTaskId();

    std::shared_ptr<CommonSetMechRotationBySpeedCmd> rotationBySpeedCmd =
            factory.CreateSetMechRotationBySpeedCmd(*rotateSpeedParam);
    CHECK_POINTER_RETURN_VALUE(rotationBySpeedCmd, INVALID_PARAMETERS_ERR, "RotationBySpeedCmd is empty.");
    auto rotateBySpeedCallback = [rotationBySpeedCmd, this]() {
        RotationAxesStatus limitInfo = static_cast<CommonSetMechRotationBySpeedCmd*>(rotationBySpeedCmd.get())
            ->GetRotationAxesStatus();
        HILOGI("Rotate By Speed callback. limit info: %{public}s", limitInfo.ToString().c_str());
        if (limitInfo.yawLimited != RotationAxisLimited::NOT_LIMITED ||
            limitInfo.rollLimited != RotationAxisLimited::NOT_LIMITED ||
            limitInfo.pitchLimited != RotationAxisLimited::NOT_LIMITED) {
            HILOGI("Rotate By Speed callback. Notify limited");
            MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(this->mechId_, limitInfo);
        }
    };
    rotationBySpeedCmd->SetResponseCallback(rotateBySpeedCallback);
    sendAdapter_->SendCommand(rotationBySpeedCmd);
    auto func = [this, callbackInfo]() {
        HILOGI("RotateBySpeed completed. tokenid: %{public}s; napicmdid: %{public}s",
               GetAnonymUint32(callbackInfo.tokenId).c_str(), callbackInfo.napiCmdId.c_str());
        MechBodyControllerService::GetInstance().NotifyOperationResult(callbackInfo.tokenId,
            callbackInfo.napiCmdId, ExecResult::COMPLETED);
        if (protocolVer_ == 0x01) {
            std::shared_ptr<CommandBase> motionCmd = factory.CreateSetMechStopCmd();
            CHECK_POINTER_RETURN(motionCmd, "StopCmd is empty.");
            sendAdapter_->SendCommand(motionCmd);
        }
    };
    uint8_t taskId = CreateResponseTaskId();
    std::string taskName = EVENT_THREAD_NAME + std::to_string(taskId);
    if (eventHandler_ != nullptr && rotateSpeedParam->duration < DEFAULT_DURATION) {
        eventHandler_->PostTask(func, taskName, rotateSpeedParam->duration);
    }
    HILOGI("Rotate by speed end.");
    return ERR_OK;
}

int32_t MotionManager::RotateBySpeedV2(std::shared_ptr<RotateBySpeedParam> rotateSpeedParam,
                                       uint32_t tokenId, std::string napiCmdId)
{
    MechNapiCommandCallbackInfo callbackInfo = {tokenId, napiCmdId};
    uint8_t responseTaskId = CreateResponseTaskId();
    {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        seqCallbacks_.insert({responseTaskId, callbackInfo});
    }
    std::shared_ptr<CommonSetMechRotationBySpeedCmd> rotationBySpeedCmd =
        CreateAndSendRotateBySpeedCommand(rotateSpeedParam, responseTaskId);
    CHECK_POINTER_RETURN_VALUE(rotationBySpeedCmd, INVALID_PARAMETERS_ERR, "RotationBySpeedCmd is empty.");
    sendAdapter_->SendCommand(rotationBySpeedCmd);
    auto timeoutFunc = [this, responseTaskId]() {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        auto it = seqCallbacks_.find(responseTaskId);
        if (it != seqCallbacks_.end()) {
            auto cbInfo = it->second;
            seqCallbacks_.erase(it);
            lock.unlock();
            MechBodyControllerService::GetInstance().NotifyOperationResult(
                cbInfo.tokenId, cbInfo.napiCmdId, ExecResult::TIMEOUT);
        }
    };
    std::string taskName = EVENT_THREAD_NAME + std::to_string(responseTaskId);
    int64_t timeoutDelayMs = static_cast<int64_t>(rotateSpeedParam->duration) + RESPONSE_TIMEOUT;
    if (eventHandler_ != nullptr && timeoutDelayMs > 0) {
        eventHandler_->PostTask(timeoutFunc, taskName, timeoutDelayMs);
    }
    HILOGI("Rotate by speed end.");
    return ERR_OK;
}

std::shared_ptr<CommonSetMechRotationBySpeedCmd> MotionManager::CreateAndSendRotateBySpeedCommand(
    std::shared_ptr<RotateBySpeedParam> rotateSpeedParam, uint8_t responseTaskId)
{
    rotateSpeedParam->taskId = CreateRotateTaskId();
    auto rotationBySpeedCmd = factory.CreateSetMechRotationBySpeedCmd(*rotateSpeedParam);
    if (rotationBySpeedCmd == nullptr) {
        return nullptr;
    }
    auto limitCallback = [rotationBySpeedCmd, this]() {
        RotationAxesStatus limitInfo = static_cast<CommonSetMechRotationBySpeedCmd*>(rotationBySpeedCmd.get())
            ->GetRotationAxesStatus();
        this->NotifyRotationLimitChange(limitInfo);
    };
    auto completionCallback = [this, responseTaskId, rotationBySpeedCmd]() {
        std::unique_lock<std::mutex> lock(seqCallbackMutex_);
        auto it = seqCallbacks_.find(responseTaskId);
        if (it != seqCallbacks_.end()) {
            ExecResult result = MapDeviceErrorCodeToExecResult(rotationBySpeedCmd->GetCmdType(),
                static_cast<CommonSetMechRotationBySpeedCmd *>(rotationBySpeedCmd.get())->GetResult());
            auto cbInfo = it->second;
            seqCallbacks_.erase(it);
            lock.unlock();
            MechBodyControllerService::GetInstance().NotifyOperationResult(
                cbInfo.tokenId, cbInfo.napiCmdId, result);
        }
    };
    rotationBySpeedCmd->SetResponseCallback([limitCallback, completionCallback]() {
        limitCallback();
        completionCallback();
    });
    return rotationBySpeedCmd;
}

void MotionManager::HandelRotateSpeedParam(std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam,
    bool &willLimitChange)
{
    if (deviceStatus_ == nullptr) {
        HILOGW("currentPosition is nullptr");
        return;
    }
    if (rotateBySpeedParam == nullptr) {
        HILOGW("rotateBySpeedParam is nullptr");
        return;
    }
    EulerAngles currentPosition;
    RotateDegreeLimit limit;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        currentPosition = deviceStatus_->eulerAngles;
        limit = deviceStatus_->rotationLimitWithOffset;
    }
    RotationAxesStatus status;
    {
        std::lock_guard<std::mutex> statusLock(statusMutex_);
        status = status_;
    }
    HILOGI("Limit is: %{public}s; YAW_OFFSET: %{public}f",
        limit.ToString().c_str(), YAW_OFFSET);
    HILOGI("current position: %{public}s", currentPosition.ToString().c_str());
    HILOGI("rotateBySpeedParam before: %{public}s", rotateBySpeedParam->ToString().c_str());
    HILOGI("status before: %{public}s", status.ToString().c_str());

    float yawResult = 0.0f;
    float rollResult = 0.0f;
    float pitchResult = 0.0f;
    CalcPredictedSpeedResults(currentPosition, rotateBySpeedParam, yawResult, rollResult, pitchResult);

    bool limitChanged = false;
    {
        // Check*Speed read/write status_: serialize with statusMutex_ (dedicated lock to
        // avoid deviceStatusMutex_ re-entry and lock-order coupling).
        std::lock_guard<std::mutex> statusLock(statusMutex_);
        CheckYawSpeed(rotateBySpeedParam, limit, yawResult);

        CheckRollSpeed(rotateBySpeedParam, limit, rollResult);

        CheckPitchSpeed(rotateBySpeedParam, limit, pitchResult);

        limitChanged = status.yawLimited != status_.yawLimited || status.rollLimited != status_.rollLimited ||
            status.pitchLimited != status_.pitchLimited;
    }

    HILOGI("status after: %{public}s", status.ToString().c_str());
    HILOGI("rotateBySpeedParam after: %{public}s", rotateBySpeedParam->ToString().c_str());
    NotifyLimitChangeIfNeeded(limitChanged);
}

void MotionManager::CalcPredictedSpeedResults(const EulerAngles &currentPosition,
    const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam, float &yawResult, float &rollResult,
    float &pitchResult)
{
    float duration = rotateBySpeedParam->duration;
    yawResult = currentPosition.yaw + rotateBySpeedParam->speed.yawSpeed * duration / MILLISECONDS_TO_SECONDS;
    rollResult = currentPosition.roll - rotateBySpeedParam->speed.rollSpeed * duration / MILLISECONDS_TO_SECONDS;
    pitchResult = currentPosition.pitch + rotateBySpeedParam->speed.pitchSpeed * duration / MILLISECONDS_TO_SECONDS;
    HILOGI("yawResult = %{public}f; rollResult = %{public}f; pitchResult = %{public}f;", yawResult, rollResult,
        pitchResult);
}

void MotionManager::NotifyLimitChangeIfNeeded(bool limitChanged)
{
    if (!limitChanged) {
        return;
    }
    HILOGI("limit state changed.");
    RotationAxesStatus currentStatus;
    {
        std::lock_guard<std::mutex> statusLock(statusMutex_);
        currentStatus = status_;
    }
    MechBodyControllerService::GetInstance().OnRotationAxesStatusChange(mechId_, currentStatus);
}

void MotionManager::CheckYawSpeed(const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam,
    const RotateDegreeLimit &limit, float yawResult)
{
    if (rotateBySpeedParam == nullptr) {
        HILOGW("rotateBySpeedParam is nullptr");
        return;
    }
    yawResult += rotateBySpeedParam->speed.yawSpeed > 0 ? YAW_OFFSET : -YAW_OFFSET;
    bool flag = yawResult < NO_LIMIT_MIN;
    while (flag) {
        yawResult += DEGREE_CIRCLED_MAX;
        flag = yawResult < NO_LIMIT_MIN;
    }
    flag = yawResult > NO_LIMIT_MAX;
    while (flag) {
        yawResult -= DEGREE_CIRCLED_MAX;
        flag = yawResult > NO_LIMIT_MAX;
    }

    if (IsLimited(limit.negMax.yaw, limit.posMax.yaw, yawResult)) {
        if (status_.yawLimited == RotationAxisLimited::POS_LIMITED  ||
            status_.yawLimited == RotationAxisLimited::NEG_LIMITED) {
            return;
        }
        if (rotateBySpeedParam->speed.yawSpeed > 0) {
            status_.yawLimited = RotationAxisLimited::POS_LIMITED;
        } else {
            status_.yawLimited = RotationAxisLimited::NEG_LIMITED;
        }
    } else {
        status_.yawLimited = RotationAxisLimited::NOT_LIMITED;
    }
}

void MotionManager::CheckRollSpeed(const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam,
    const RotateDegreeLimit &limit, float rollResult)
{
    if (rotateBySpeedParam == nullptr) {
        HILOGW("rotateBySpeedParam is nullptr");
        return;
    }
    bool flag = rollResult < NO_LIMIT_MIN;
    while (flag) {
        rollResult += DEGREE_CIRCLED_MAX;
        flag = rollResult < NO_LIMIT_MIN;
    }
    flag = rollResult > NO_LIMIT_MAX;
    while (flag) {
        rollResult -= DEGREE_CIRCLED_MAX;
        flag = rollResult > NO_LIMIT_MAX;
    }
    if (IsLimited(limit.negMax.roll, limit.posMax.roll, rollResult)) {
        if (rotateBySpeedParam->speed.rollSpeed > 0) {
            status_.rollLimited = RotationAxisLimited::POS_LIMITED;
        } else {
            status_.rollLimited = RotationAxisLimited::NEG_LIMITED;
        }
    } else {
        status_.rollLimited = RotationAxisLimited::NOT_LIMITED;
    }
}

void MotionManager::CheckPitchSpeed(const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam,
    const RotateDegreeLimit &limit, float pitchResult)
{
    if (rotateBySpeedParam == nullptr) {
        HILOGW("rotateBySpeedParam is nullptr");
        return;
    }
    bool flag = pitchResult < NO_LIMIT_MIN;
    while (flag) {
        pitchResult += DEGREE_CIRCLED_MAX;
        flag = pitchResult < NO_LIMIT_MIN;
    }
    flag = pitchResult > NO_LIMIT_MAX;
    while (flag) {
        pitchResult -= DEGREE_CIRCLED_MAX;
        flag = pitchResult > NO_LIMIT_MAX;
    }
    if (IsLimited(limit.negMax.pitch, limit.posMax.pitch, pitchResult)) {
        if (status_.pitchLimited == RotationAxisLimited::POS_LIMITED  ||
            status_.pitchLimited == RotationAxisLimited::NEG_LIMITED) {
            return;
        }
        if (rotateBySpeedParam->speed.pitchSpeed > 0) {
            status_.pitchLimited = RotationAxisLimited::POS_LIMITED;
        } else {
            status_.pitchLimited = RotationAxisLimited::NEG_LIMITED;
        }
    } else {
        status_.pitchLimited = RotationAxisLimited::NOT_LIMITED;
    }
}

int32_t MotionManager::StopRotate(uint32_t &tokenId, std::string &napiCmdId)
{
    HILOGI("Stop rotate start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    if (protocolVer_ == 0x01) {
        std::shared_ptr<CommandBase> motionCmd = factory.CreateSetMechStopCmd();
        CHECK_POINTER_RETURN_VALUE(motionCmd, INVALID_PARAMETERS_ERR, "StopCmd is empty.");
        sendAdapter_->SendCommand(motionCmd);
        MechBodyControllerService::GetInstance().NotifyOperationResult(tokenId, napiCmdId, ExecResult::COMPLETED);
    } else if (deviceBaseInfo_.devType == static_cast<uint8_t>(MechType::WHEEL_BASE)) {
        std::shared_ptr<CommandBase> motionWheelCmd =
            factory.CreateWheelSetMechMotionControlCmd(ControlCommand::STOP);
        CHECK_POINTER_RETURN_VALUE(motionWheelCmd, INVALID_PARAMETERS_ERR, "Wheel StopCmd is empty.");
        sendAdapter_->SendCommand(motionWheelCmd);
        MechBodyControllerService::GetInstance().NotifyOperationResult(tokenId, napiCmdId, ExecResult::COMPLETED);
    } else {
        std::shared_ptr<CommandBase> motionCmd = factory.CreateSetMechMotionControlCmd(ControlCommand::STOP);
        CHECK_POINTER_RETURN_VALUE(motionCmd, INVALID_PARAMETERS_ERR, "StopCmd is empty.");
        sendAdapter_->SendCommand(motionCmd);
        MechBodyControllerService::GetInstance().NotifyOperationResult(tokenId, napiCmdId, ExecResult::COMPLETED);
    }
    HILOGI("Stop rotate end.");
    return ERR_OK;
}

int32_t MotionManager::GetSpeedControlTimeLimit(std::shared_ptr<TimeLimit> &timeLimit)
{
    HILOGI("GetSpeedControlTimeLimit start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    if (timeLimit == nullptr) {
        timeLimit = std::make_shared<TimeLimit>();
    }
    timeLimit->min = 0;
    timeLimit->max = DEFAULT_DURATION;
    return ERR_OK;
}

int32_t MotionManager::GetRotateSpeedLimit(RotateSpeedLimit &speedLimit)
{
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        speedLimit = deviceStatus_->rotateSpeedLimit;
    }
    return ERR_OK;
}

int32_t MotionManager::GetCurrentPosition(std::shared_ptr<EulerAngles> &eulerAngles)
{
    HILOGI("GetCurrentPosition start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        eulerAngles = std::make_shared<EulerAngles>(deviceStatus_->eulerAngles);
    }
    return ERR_OK;
}

int32_t MotionManager::GetRotationLimit(RotateDegreeLimit &rotationLimit)
{
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        rotationLimit = deviceStatus_->rotationLimit;
    }
    return ERR_OK;
}

void MotionManager::UpdateTrackingTime()
{
    lastTrackingFrameTime_ = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(deviceStatusMutex_);
    if (deviceStatus_->trackingStatus == MechTrackingStatus::MECH_TK_ENABLE_NO_TARGET) {
        deviceStatus_->trackingStatus = MechTrackingStatus::MECH_TK_ENABLE_WITH_TARGET;
        std::shared_ptr<CommonSetMechCameraTrackingEnableCmd> tkCmd = nullptr;
        tkCmd = factory.CreateSetMechCameraTrackingEnableCmd(deviceStatus_->trackingStatus);
        HILOGI("tkCmd, is:MECH_TK_ENABLE_WITH_TARGET.");
        if (sendAdapter_ != nullptr) {
            sendAdapter_->SendCommand(tkCmd);
        }
    }
}

void MotionManager::SetAutoCentering(bool isAutoCentering)
{
    HILOGI("Set auto centering: %{public}d", isAutoCentering);
    isAutoCentering_.store(isAutoCentering);
}

int32_t MotionManager::SetMechCameraTrackingFrame(const std::shared_ptr<TrackingFrameParams> trackingFrameParams)
{
    HILOGD("SetMechCameraTrackingFrame start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    CHECK_POINTER_RETURN_VALUE(trackingFrameParams, INVALID_PARAMETERS_ERR, "trackingFrameParams");

    auto cameraTrackingFrameCallback = [this]() {
    };

    if (deviceStatus_ == nullptr) {
        HILOGE("deviceStatus_ is nullptr");
        return INVALID_PARAMETERS_ERR;
    }
    // Snapshot under deviceStatusMutex_ and release it before UpdateTrackingTime(),
    // which takes deviceStatusMutex_ itself (non-recursive: holding it here would deadlock).
    bool isTrackingEnabled = false;
    MechTrackingStatus trackingStatus = MechTrackingStatus::MECH_TK_DISABLE;
    {
        std::unique_lock<std::mutex> lock(deviceStatusMutex_);
        isTrackingEnabled = deviceStatus_->isEnabled;
        trackingStatus = deviceStatus_->trackingStatus;
    }
    if (!isTrackingEnabled || trackingStatus == MechTrackingStatus::MECH_TK_DISABLE ||
        !needSendTrackingData_ || isAutoCentering_.load()) {
        HILOGE("device tracking is not enabled, isEnabled: %{public}d, trackingStatus: %{public}d, "
               "needSendTrackingData_: %{public}d, isAutoCentering_: %{public}d",
            isTrackingEnabled,
            static_cast<int32_t>(trackingStatus),
            needSendTrackingData_.load(),
            isAutoCentering_.load());
        return ERR_OK;
    }

    HILOGD("Start tracking.");
    UpdateTrackingTime();

    std::shared_ptr<CommandBase> cameraTrackingFrameCmd = factory
            .CreateSetMechCameraTrackingFrameCmd(*trackingFrameParams);
    CHECK_POINTER_RETURN_VALUE(cameraTrackingFrameCmd, INVALID_PARAMETERS_ERR, "CameraTrackingFrameCmd is empty.");
    cameraTrackingFrameCmd->SetResponseCallback(cameraTrackingFrameCallback);
    cameraTrackingFrameCmd->SetTimeoutCallback(SetTimeout);
    std::chrono::microseconds nowUs =
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch());
    cameraTrackingFrameCmd->SetTimestamp(nowUs.count());

    sendAdapter_->SendCommand(cameraTrackingFrameCmd);
    UpdateTrackingDfxInfo(trackingFrameParams);
    return ERR_OK;
}

void MotionManager::UpdateTrackingDfxInfo(const std::shared_ptr<TrackingFrameParams> trackingFrameParams)
{
    uint64_t tmpTime = static_cast<uint64_t>(std::chrono::time_point_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now()).time_since_epoch().count());
    uint64_t trackingDuration = static_cast<uint64_t>(trackingFrameParams->timeDelay);
    uint64_t lastTime = McCameraTrackingController::GetInstance().GetPredictDfxCurTime();
    bool isFail = lastTime > 0 && tmpTime > lastTime && (tmpTime - lastTime) > PORECAST_MS_TO_S;
    {
        std::lock_guard<std::mutex> lock(controlInfoMutex_);
        controlInfo_.trackingDuration = trackingDuration;
        if (lastTime > 0) {
            if (isFail) {
                controlInfo_.failNumber++;
            } else {
                controlInfo_.successNumber++;
            }
        }
    }
}

int32_t MotionManager::GetMechCameraTrackingEnabled(bool &isEnabled)
{
    HILOGI("GetCameraTrackingEnabled start.");
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        isEnabled = deviceStatus_->isEnabled;
    }
    return ERR_OK;
}

int32_t MotionManager::SetMechCameraTrackingEnabled(bool &isEnabled)
{
    HILOGI("SetMechCameraTrackingEnabled start.");
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        if (deviceStatus_ == nullptr) {
            HILOGE("device Status is nullptr");
            return ERR_OK;
        }
        deviceStatus_->isEnabled = isEnabled;
        deviceStatus_->trackingStatus =
            isEnabled ? MechTrackingStatus::MECH_TK_ENABLE_NO_TARGET : MechTrackingStatus::MECH_TK_DISABLE;
        std::shared_ptr<CommonSetMechCameraTrackingEnableCmd> tkCmd =
            factory.CreateSetMechCameraTrackingEnableCmd(deviceStatus_->trackingStatus);
        sendAdapter_->SendCommand(tkCmd);
        HILOGI("device Status is enable: %{public}s", deviceStatus_->isEnabled ? "true" : "false");
    }
    McControllerManager::GetInstance().OnTrackingEvent(mechId_,
        isEnabled ? TrackingEvent::CAMERA_TRACKING_USER_ENABLED : TrackingEvent::CAMERA_TRACKING_USER_DISABLED);
    return ERR_OK;
}

int32_t MotionManager::SetMechCameraTrackingLayout(const std::shared_ptr<LayoutParams> layoutParams)
{
    HILOGI("SetCameraTrackingLayout start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    CHECK_POINTER_RETURN_VALUE(layoutParams, INVALID_PARAMETERS_ERR, "layoutParams");
    auto cameraTrackingLayoutCallback = [this]() {
    };

    std::shared_ptr<CommandBase> cameraTrackingLayoutCmd = factory
            .CreateSetMechCameraTrackingLayoutCmd(*layoutParams);
    CHECK_POINTER_RETURN_VALUE(cameraTrackingLayoutCmd, INVALID_PARAMETERS_ERR, "cameraTrackingLayoutCmd");
    cameraTrackingLayoutCmd->SetResponseCallback(cameraTrackingLayoutCallback);
    cameraTrackingLayoutCmd->SetTimeoutCallback(SetTimeout);
    sendAdapter_->SendCommand(cameraTrackingLayoutCmd);
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        deviceStatus_->layoutParams = *layoutParams;
    }
    HILOGI("SetCameraTrackingLayout end.");
    return ERR_OK;
}

int32_t MotionManager::GetMechCameraTrackingLayout(std::shared_ptr<LayoutParams> &layoutParams)
{
    HILOGI("GetCameraTrackingLayout start.");
    std::shared_ptr<GetMechCameraTrackingLayoutCmd> cameraTrackingLayoutCmd = factory
            .CreateGetMechCameraTrackingLayoutCmd();
    auto cameraTrackingLayoutCallback = [this, cameraTrackingLayoutCmd]() {
        HILOGI("GetCameraTrackingLayout: %{public}s", cameraTrackingLayoutCmd->GetParams().ToString().c_str());
    };

    CHECK_POINTER_RETURN_VALUE(cameraTrackingLayoutCmd, INVALID_PARAMETERS_ERR, "cameraTrackingLayoutCmd");
    cameraTrackingLayoutCmd->SetResponseCallback(cameraTrackingLayoutCallback);
    cameraTrackingLayoutCmd->SetTimeoutCallback(SetTimeout);
    sendAdapter_->SendCommand(cameraTrackingLayoutCmd);
    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        layoutParams = std::make_shared<LayoutParams>(deviceStatus_->layoutParams);
    }
    return ERR_OK;
}

void MotionManager::MechkitIntelligentInfoReport(const CameraInfoParams &mechCameraInfo)
{
    HILOGI("start.");
    uint8_t cameraMode = static_cast<uint8_t>(McCameraTrackingController::GetInstance().GetCamereModeInfo());
    uint32_t tokenId = McCameraTrackingController::GetInstance().GetTokenIdOfCurrentCameraInfo();
    std::string packageName = MechBodyControllerService::GetAppNameByTokenId(tokenId);
    float_t zoomRatio = mechCameraInfo.zoomFactor;
    uint8_t cameraType = static_cast<uint8_t>(mechCameraInfo.cameraType);
    {
        std::lock_guard<std::mutex> lock(controlInfoMutex_);
        controlInfo_.cameraMode = cameraMode;
        controlInfo_.packageName = packageName;
        controlInfo_.zoomRatio = zoomRatio;
        controlInfo_.cameraType = cameraType;
    }
}

int32_t MotionManager::SetMechCameraInfo(const CameraInfoParams &mechCameraInfo)
{
    HILOGI("SetMechCameraInfo start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }
    auto setMechCameraInfoCallback = [this]() {
        SetMechCameraInfo_ = true;
        };
    std::shared_ptr<CommandBase> cameraInfoCmd = factory.CreateSetMechCameraInfoCmd(mechCameraInfo);
    CHECK_POINTER_RETURN_VALUE(cameraInfoCmd, INVALID_PARAMETERS_ERR, "cameraInfoCmd is empty.");
    cameraInfoCmd->SetResponseCallback(setMechCameraInfoCallback);
    CHECK_POINTER_RETURN_VALUE(sendAdapter_, INVALID_PARAMETERS_ERR, "sendAdapter_ is empty.");
    sendAdapter_->SendCommand(cameraInfoCmd);
    MechkitIntelligentInfoReport(mechCameraInfo);
    HILOGI("SetMechCameraInfo end.");
    return ERR_OK;
}

int32_t MotionManager::SetMechScreenInfo(const ScreenInfoParams &screenInfo)
{
    HILOGI("SetScreenInfo start.");
    if (deviceBaseInfo_.devType != static_cast<uint8_t>(MechType::WHEEL_BASE)) {
        HILOGE("Device is not need screen info.");
        return DEVICE_NOT_NEED_SCREEN_INFO;
    }
    auto setScreenInfoCallback = [this]() {
        setMechScreenInfo_ = true;
    };
    auto screenInfoCmd = factory.CreateSetMechPhoneStatusCmd(screenInfo);
    CHECK_POINTER_RETURN_VALUE(screenInfoCmd, INVALID_PARAMETERS_ERR, "screenInfoCmd is empty.");
    screenInfoCmd->SetResponseCallback(setScreenInfoCallback);
    CHECK_POINTER_RETURN_VALUE(sendAdapter_, INVALID_PARAMETERS_ERR, "sendAdapter_ is empty.");
    sendAdapter_->SendCommand(screenInfoCmd);
    HILOGI("SetScreenInfo end.");
    return ERR_OK;
}

int32_t MotionManager::GetMechBaseInfo(std::shared_ptr<MechBaseInfo> &mechBaseInfo)
{
    HILOGI("GetMechBaseInfo start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    if (deviceStatus_->mechBaseInfo.obtainable) {
        mechBaseInfo = std::make_shared<MechBaseInfo>(deviceStatus_->mechBaseInfo);
    } else {
        HILOGE("No basic platform information is found.");
        return INVALID_PARAMETERS_ERR;
    }
    return ERR_OK;
}

int32_t MotionManager::GetMechCapabilityInfo(std::shared_ptr<MechCapabilityInfo> &mechCapabilityInfo)
{
    HILOGI("GetMechCapabilityInfo start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    if (deviceStatus_->mechCapabilityInfo.obtainable) {
        mechCapabilityInfo = std::make_shared<MechCapabilityInfo>(deviceStatus_->mechCapabilityInfo);
    } else {
        HILOGE("No capability platform information is found.");
        return INVALID_PARAMETERS_ERR;
    }
    return ERR_OK;
}

int32_t MotionManager::GetRotationAxesStatus(const int32_t &mechId, RotationAxesStatus &axesStatus)
{
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        axesStatus = deviceStatus_->rotationAxesStatus;
    }
    return ERR_OK;
}

int32_t MotionManager::PerformPresetAction(PresetAction action, int32_t delay)
{
    HILOGI("called, action %{public}d", static_cast<int32_t>(action));
    std::vector<RotateParam> trace;
    std::shared_ptr<CommonSetMechRotationTraceCmd> setMechRotationTraceCmd = nullptr;
    uint16_t taskId = CreateRotateTaskId();
    switch (action) {
        case PresetAction::NOD: {
            for (auto action : NOD_ACTIONS) {
                trace.push_back(action);
            }
            setMechRotationTraceCmd = factory.CreateSetMechRotationTraceCmd(taskId, trace);
            CHECK_POINTER_RETURN_VALUE(sendAdapter_, INVALID_PARAMETERS_ERR, "sendAdapter_");
            sendAdapter_->SendCommand(setMechRotationTraceCmd, delay);
            break;
        }
        default:
            break;
    }
    return ERR_OK;
}

void MotionManager::JudgingYawLimit(RotateDegreeLimit& limit)
{
    if (limit.posMax.yaw == NO_LIMIT_MAX && limit.negMax.yaw == NO_LIMIT_MIN) {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        deviceStatus_->yawLimit = false;
    } else {
        std::unique_lock <std::mutex> lock(this->deviceStatusMutex_);
        deviceStatus_->yawLimit = true;
    }

    if (limit.posMax.pitch == NO_LIMIT_MAX && limit.negMax.pitch == NO_LIMIT_MIN) {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        deviceStatus_->pitchLimit = false;
    } else {
        std::unique_lock <std::mutex> lock(this->deviceStatusMutex_);
        deviceStatus_->pitchLimit = true;
    }

    if (limit.posMax.roll == NO_LIMIT_MAX && limit.negMax.roll == NO_LIMIT_MIN) {
        std::unique_lock <std::mutex> lock(deviceStatusMutex_);
        deviceStatus_->rollLimit = false;
    } else {
        std::unique_lock <std::mutex> lock(this->deviceStatusMutex_);
        deviceStatus_->rollLimit = true;
    }
}

void MotionManager::AbsolutelyEulerAnglesJudgingLimitLocked(EulerAngles& eulerAngles)
{
    HILOGI("called begin, EulerAngles %{public}s", eulerAngles.ToString().c_str());
    if (deviceStatus_ == nullptr) {
        HILOGW("deviceStatus_ is empty.");
        return;
    }
    eulerAngles.yaw += deviceStatus_->eulerAngles.yaw;
    eulerAngles.roll = 0;
    eulerAngles.pitch += deviceStatus_->eulerAngles.pitch;
    auto status = deviceStatus_->rotationAxesStatus;
    auto limit = deviceStatus_->rotationLimit;
    HILOGI("called end, EulerAngles %{public}s", eulerAngles.ToString().c_str());
}

void MotionManager::LimitCalculationLocked(EulerAngles& position, RotationAxesStatus& status, bool callback)
{
    HILOGI("called begin, EulerAngles %{public}s", position.ToString().c_str());
    if (this->deviceStatus_ == nullptr) {
        HILOGE("deviceStatus_ is nullptr, can not get limit info");
        return;
    }
    float roll = position.roll;
    float pitch = position.pitch;
    float yaw = position.yaw;
    auto limit = this->deviceStatus_->rotationLimitWithOffset;
    HILOGI("Limit is: %{public}s; YAW_OFFSET: %{public}f",
        this->deviceStatus_->rotationLimitWithOffset.ToString().c_str(), YAW_OFFSET);
    if (deviceStatus_->rollLimit) {
        if (std::abs(roll - limit.posMax.roll) <= YAW_DISCREPANCY) {
            status.rollLimited = RotationAxisLimited::POS_LIMITED;
        } else if (std::abs(roll - limit.negMax.roll) <= YAW_DISCREPANCY) {
            status.rollLimited = RotationAxisLimited::NEG_LIMITED;
        } else {
            status.rollLimited = RotationAxisLimited::NOT_LIMITED;
        }
    }
    if (deviceStatus_->pitchLimit) {
        if (pitch > limit.posMax.pitch) {
            status.pitchLimited = RotationAxisLimited::POS_LIMITED;
        } else if (pitch < limit.negMax.pitch) {
            status.pitchLimited = RotationAxisLimited::NEG_LIMITED;
        } else {
            status.pitchLimited = RotationAxisLimited::NOT_LIMITED;
        }
    }
    if (deviceStatus_->yawLimit) {
        float yawOff = yaw - YAW_OFFSET < NO_LIMIT_MIN ? yaw - YAW_OFFSET + DEGREE_CIRCLED_MAX : yaw - YAW_OFFSET;
        if (yawOff > limit.posMax.yaw) {
            status.yawLimited = RotationAxisLimited::POS_LIMITED;
        } else if (yawOff < limit.negMax.yaw) {
            status.yawLimited = RotationAxisLimited::NEG_LIMITED;
        } else {
            status.yawLimited = RotationAxisLimited::NOT_LIMITED;
        }
    }
    if (callback && deviceStatus_->rotationAxesStatus != status) {
        deviceStatus_->rotationAxesStatus = status;
    }
}

int32_t MotionManager::ActionGimbalFeatureControl(const ActionControlParams &actionControlParams)
{
    HILOGI("ActionGimbalFeatureControl start.");
    if (protocolVer_ >= 0x02) {
        return ERR_OK;
    }
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    std::shared_ptr<CommandBase> actionControlCmd = factory.CreateActionGimbalFeatureControlCmd(actionControlParams);
    CHECK_POINTER_RETURN_VALUE(actionControlCmd, INVALID_PARAMETERS_ERR, "actionControlCmd is empty.");
    sendAdapter_->SendCommand(actionControlCmd);
    HILOGI("ActionGimbalFeatureControl end.");
    return ERR_OK;
}

std::string MotionManager::GetDeviceRealName()
{
    std::lock_guard<std::mutex> lock(deviceRealNameVisitMutex_);
    return deviceRealName_;
}

bool MotionManager::GetIsFirstConnect() const
{
    return isFirstConnect_;
}

int8_t MotionManager::GetDeviceType() const
{
    return deviceBaseInfo_.devType;
}

void MotionManager::SetIsFirstConnect(bool isFirstConnect)
{
    isFirstConnect_ = isFirstConnect;
}

int32_t MotionManager::GetMechId() const
{
    return mechId_;
}

void MotionManager::SetDeviceRealName(const std::string &deviceRealName)
{
    std::lock_guard<std::mutex> lock(deviceRealNameVisitMutex_);
    deviceRealName_ = deviceRealName;
    deviceRealNameVisitCon_.notify_all();
}

const std::string &MotionManager::TryGetDeviceRealNameSync(uint32_t timeoutMs)
{
    std::unique_lock<std::mutex> lock(deviceRealNameVisitMutex_);
    if (!deviceRealNameVisitCon_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
        [this] { return !deviceRealName_.empty(); })) {
        HILOGE("wait timeout, deviceRealName not set.");
        return deviceRealName_;
    }
    HILOGI("deviceRealName not empty return.");
    return deviceRealName_;
}

int32_t MotionManager::IsSupportAction(uint32_t tokenId, ActionType actionType, bool &isSupport)
{
    HILOGI("isSupportAction start.");
    if (MechConnectManager::GetInstance().GetMechState(mechId_) != AttachmentStateMap::ATTACHED) {
        HILOGE("Access is not allowed if the phone is not placed on mech.");
        return DEVICE_NOT_PLACED_ON_MECH;
    }

    if (actionType == ActionType::LANDSCAPE_PORTRAIT_SWITCH) {
        HILOGI("actionType is LANDSCAPE_PORTRAIT_SWITCH, protocolVer_: 0x%{public}x", protocolVer_);
        if (protocolVer_ == 0x01) {
            isSupport = true;
        } else if (protocolVer_ >= 0x02) {
            isSupport = deviceCapabilityInfo_.switchAble;
        } else {
            isSupport = isSupportMoveCapability(actionType);
        }
    } else if (actionType == ActionType::HEAD_TURN_TO_BASE) {
        if (protocolVer_ == 0x01) {
            isSupport = false;
        } else if (protocolVer_ >= 0x02) {
            isSupport = deviceCapabilityInfo_.centerAble;
        }
    } else if (actionType == ActionType::BASE_TURN_TO_HEAD) {
        {
            std::lock_guard<std::mutex> lock(wheelCapabilityInfoMutex_);
            isSupport = wheelCapabilityInfo_.chassisCenteringCap == 1;
        }
    } else {
        isSupport = isSupportMoveCapability(actionType);
    }

    HILOGI("actionType:%{public}d, isSupport: %{public}d .", actionType, isSupport);
    return ERR_OK;
}

void MotionManager::UpdateAppForegroundInfo(const AppExecFwk::AppStateData &appStateData)
{
    HILOGI("start.");
    std::lock_guard<std::mutex> lock(appForegroundInfoMutex_);
    auto it = std::find_if(appForegroundInfos_.begin(), appForegroundInfos_.end(),
        [appStateData](const AppForegroundInfo& appForegroundInfo) {
        return appForegroundInfo.bundleName == appStateData.bundleName;
    });
    int64_t timeNow = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::
            system_clock::now().time_since_epoch()).count();
    if (it == appForegroundInfos_.end()) {
        if (appStateData.state == APP_STATE_FOREGROUND) {
            AppForegroundInfo foregroundInfo;
            foregroundInfo.bundleName = appStateData.bundleName;
            foregroundInfo.state = appStateData.state;
            foregroundInfo.startTime = timeNow;
            appForegroundInfos_.insert(foregroundInfo);
            HILOGI("app foreground info init, appName:%{public}s, state:%{public}d, startTime:%{public}lld",
                foregroundInfo.bundleName.c_str(), foregroundInfo.state,
                static_cast<long long>(foregroundInfo.startTime));
        }
        return;
    }

    AppForegroundInfo newForegroundInfo = *it;
    HILOGI("appName:%{public}s, state:%{public}d, startTime:%{public}lld, nowTime:%{public}lld,duration:%{public}llu",
        newForegroundInfo.bundleName.c_str(), newForegroundInfo.state,
        static_cast<long long>(newForegroundInfo.startTime), static_cast<long long>(timeNow),
        static_cast<unsigned long long>(newForegroundInfo.duration));
    if (appStateData.state == APP_STATE_FOREGROUND) {
        if (newForegroundInfo.state != APP_STATE_FOREGROUND) {
            newForegroundInfo.state = APP_STATE_FOREGROUND;
            newForegroundInfo.startTime = timeNow;
        }
    } else if (appStateData.state == APP_STATE_BACKGROUND || appStateData.state == APP_STATE_TERMINATED) {
        if (newForegroundInfo.state == APP_STATE_FOREGROUND) {
            newForegroundInfo.state = appStateData.state;
            uint64_t duration = static_cast<uint64_t>(timeNow - newForegroundInfo.startTime);
            newForegroundInfo.duration += duration;
        }
    }
    appForegroundInfos_.erase(it);
    appForegroundInfos_.insert(newForegroundInfo);
    HILOGI("end. appName:%{public}s, state:%{public}d, startTime:%{public}lld,duration:%{public}llu",
        newForegroundInfo.bundleName.c_str(), newForegroundInfo.state,
        static_cast<long long>(newForegroundInfo.startTime),
        static_cast<unsigned long long>(newForegroundInfo.duration));
}

void MotionManager::UpdateEndtimeAndCompute()
{
    std::lock_guard<std::mutex> lock(appForegroundInfoMutex_);
    int64_t timeNow = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::
        system_clock::now().time_since_epoch()).count();

    std::vector<AppForegroundInfo> appInfos(appForegroundInfos_.begin(), appForegroundInfos_.end());
    HILOGI("start. timeNow:%{public}lld, app nums:%{public}zu, appInfo size: %{public}zu",
        static_cast<long long>(timeNow), appForegroundInfos_.size(), appInfos.size());
    for (auto& info : appInfos) {
        if (info.state == APP_STATE_FOREGROUND) {
            HILOGI("compute.appName:%{public}s, state:%{public}d, startTime:%{public}lld,duration:%{public}llu",
                info.bundleName.c_str(), info.state,
                static_cast<long long>(info.startTime),
                static_cast<unsigned long long>(info.duration));
            uint64_t duration = static_cast<uint64_t>(timeNow - info.startTime);
            info.duration += duration;
        }
        HILOGI("appName:%{public}s, state:%{public}d, startTime:%{public}lld,duration:%{public}llu",
            info.bundleName.c_str(), info.state,
            static_cast<long long>(info.startTime),
            static_cast<unsigned long long>(info.duration));
    }
    std::sort(appInfos.begin(), appInfos.end(),
        [](const AppForegroundInfo& a, const AppForegroundInfo& b) {
            return a.duration > b.duration;
        });
    size_t topCount = std::min(appInfos.size(), static_cast<size_t>(5));
    {
        std::lock_guard<std::mutex> controlInfoLock(controlInfoMutex_);
        // 更新成员变量controlInfo_的appName和existenceTime
        controlInfo_.appName.clear();
        controlInfo_.existenceTime.clear();

        for (size_t i = 0; i < topCount; ++i) {
            controlInfo_.appName.push_back(appInfos[i].bundleName);
            controlInfo_.existenceTime.push_back(appInfos[i].duration);
        }
    }

    // 清空set中的数据
    appForegroundInfos_.clear();
}

MechEventListenerImpl::MechEventListenerImpl(std::shared_ptr<MotionManager> motionManager)
{
    HILOGI("MechEventListenerImpl called");
    motionManager_ = motionManager;
}

MechEventListenerImpl::~MechEventListenerImpl()
{
    HILOGI("MechEventListenerImpl called");
}

void MechEventListenerImpl::MechAttitudeNotify(const std::shared_ptr<CommonRegisterMechPositionInfoCmd> &cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechAttitudeNotify(cmd);
}

void MechEventListenerImpl::MechButtonEventNotify(const std::shared_ptr<CommonRegisterMechKeyEventCmd> &cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechButtonEventNotify(cmd);
}

void MechEventListenerImpl::MechParamNotify(const std::shared_ptr<CommonRegisterMechStateInfoCmd> &cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechParamNotify(cmd);
}

void MechEventListenerImpl::MechGenericEventNotify(const std::shared_ptr<NormalRegisterMechGenericEventCmd>& cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechGenericEventNotify(cmd);
}

void MechEventListenerImpl::MechCliffInfoNotify(const std::shared_ptr<RegisterMechCliffInfoCmd>& cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechCliffInfoNotify(cmd);
}
void MechEventListenerImpl::MechObstacleInfoNotify(const std::shared_ptr<RegisterMechObstacleInfoCmd>& cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechObstacleInfoNotify(cmd);
}

void MechEventListenerImpl::MechExecutionResultNotify(const std::shared_ptr<RegisterMechControlResultCmd> &cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechExecutionResultNotify(cmd);
}

void MechEventListenerImpl::MechWheelZoomNotify(const std::shared_ptr<RegisterMechWheelDataCmd> &cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechWheelZoomNotify(cmd);
}

void MechEventListenerImpl::MechTrackingStatusNotify(const std::shared_ptr<CommonRegisterMechTrackingEnableCmd> &cmd)
{
    CHECK_POINTER_RETURN(motionManager_, "motionManager_");
    motionManager_->MechTrackingStatusNotify(cmd);
}

MechNapiCommandCallbackInfo::MechNapiCommandCallbackInfo(uint32_t &tokenId, std::string &napiCmdId)
    : tokenId(tokenId), napiCmdId(napiCmdId)
{
}
AbilityStateListener::AbilityStateListener(std::shared_ptr<MotionManager> motionManager)
{
    HILOGI("AbilityStateListener called");
    motionManager_ = motionManager;
}

AbilityStateListener::~AbilityStateListener()
{
    HILOGI("AbilityStateListener destroyed");
}
void AbilityStateListener::OnAbilityStateChanged(const AppExecFwk::AbilityStateData &abilityStateData)
{
    HILOGI("bundleName:%{public}s, state:%{public}d, abilityName:%{public}s",
        abilityStateData.bundleName.c_str(),
        abilityStateData.abilityState,
        abilityStateData.abilityName.c_str());

    if (abilityStateData.abilityName == FIRST_CONNECT_ABILITY_NAME &&
        abilityStateData.bundleName == FIRST_CONNECT_BUNDLE_NAME) {
        motionManager_->isFirstConnectedAbilityForground = (
            abilityStateData.abilityState == ABILITY_STATE_FOREGROUND);
    }

    if (abilityStateData.abilityName == DEVICE_CONNECT_ABILITY_NAME &&
        abilityStateData.bundleName == AILIFESVC_BUNDLE_NAME &&
        abilityStateData.abilityState == ABILITY_STATE_BACKGROUND) {
        HILOGI("ailive is not foreground");

        int32_t ret = motionManager_->StartFirstConnectWindow();
        if (ret != ERR_OK) {
            HILOGI("not first connect");
            motionManager_->ConnectAbility();
        }
    } else if (abilityStateData.abilityName == FIRST_CONNECT_ABILITY_NAME &&
        abilityStateData.bundleName == FIRST_CONNECT_BUNDLE_NAME &&
        abilityStateData.abilityState == ABILITY_STATE_BACKGROUND) {
        HILOGI("first connect is not foreground");
        motionManager_->ConnectAbility();
    }
}

void AbilityStateListener::OnAppStateChanged(const AppExecFwk::AppStateData &appStateData)
{
    HILOGI("bundleName:%{public}s, state:%{public}d", appStateData.bundleName.c_str(), appStateData.state);
    if (appStateData.bundleName == SCENEBOARD_BUNDLE_NAME) {
        return;
    }
    if (appStateData.bundleName == CELIA_BUNDLE_NAME) {
        motionManager_->SetCeliaForeground(appStateData.state == APP_STATE_FOREGROUND);
        HILOGI("Celia foreground state: %{public}d", motionManager_->IsCeliaForeground());
    }
    motionManager_->UpdateAppForegroundInfo(appStateData);
}
} // namespace MechBodyController
} // namespace OHOS
