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

#ifndef OHOS_EB_MOTION_MANAGER_H
#define OHOS_EB_MOTION_MANAGER_H

#include <string>
#include <mutex>
#include <atomic>
#include <thread>
#include <sys/prctl.h>

#include "event_handler.h"
#include "mc_send_adapter.h"
#include "iremote_broker.h"
#include "ipc_skeleton.h"
#include "mechbody_controller_types.h"
#include "key_event.h"
#include "input_manager.h"
#include "mc_command_factory.h"
#include "ability_manager_client.h"
#include "app_mgr_interface.h"
#include "system_ability_definition.h"
#include "iservice_registry.h"
#include "string_wrapper.h"
#include "int_wrapper.h"
#include "notification_utils.h"
#include "application_state_observer_stub.h"
#include "../dotReport/hisysevent_utils.h"

namespace OHOS {
namespace MechBodyController {

struct DeviceStatus {
    bool isEnabled = true;
    MechStateInfo stateInfo;
    LayoutParams layoutParams;
    int32_t duration = 500;
    bool yawLimit = false;
    bool pitchLimit = false;
    bool rollLimit = false;
    EulerAngles eulerAngles;
    RotateDegreeLimit rotationLimit;
    RotateDegreeLimit rotationLimitWithOffset;
    RotateSpeedLimit rotateSpeedLimit;
    MechBaseInfo mechBaseInfo;
    MechCapabilityInfo mechCapabilityInfo;
    RotationAxesStatus rotationAxesStatus;
    MechTrackingStatus trackingStatus;
};

struct MechNapiCommandCallbackInfo {
    MechNapiCommandCallbackInfo(uint32_t &tokenId, std::string &napiCmdId);

    uint32_t tokenId;
    std::string napiCmdId;
    bool willLimitChange = false;
    bool needRestoreTracking = false;

    std::string ToString() const
    {
        return "napiCmdId: " + napiCmdId +
               ", willLimitChange: " + std::to_string(willLimitChange) +
               ", needRestoreTracking: " + std::to_string(needRestoreTracking);
    }
};

class MotionManager : public IMechEventListener, public std::enable_shared_from_this<MotionManager> {
public:
    MotionManager(const std::shared_ptr<TransportSendAdapter> sendAdapter, int32_t mechId, bool isFirstConnect = false,
        const uint32_t &deviceIdentifier = 0x00000000);
    int32_t Init();

public:
    ~MotionManager();
    MotionManager(const MotionManager&) = delete;
    MotionManager& operator=(const MotionManager&) = delete;

    void RegisterEventListener();
    void RegisterBaseEvents();
    void RegisterExtendedAndTrackingEvents();
    void RegisterEventListenerV01();
    int32_t Rotate(std::shared_ptr<RotateParam> rotateParam, uint32_t &tokenId, std::string &napiCmdId);
    int32_t RotateBySpeed(std::shared_ptr<RotateBySpeedParam> rotateSpeedParam,
                          uint32_t &tokenId, std::string &napiCmdId);
    int32_t StopRotate(uint32_t &tokenId, std::string &napiCmdId);

    int32_t GetSpeedControlTimeLimit(std::shared_ptr<TimeLimit> &timeLimit);
    int32_t GetRotateSpeedLimit(RotateSpeedLimit &speedLimit);
    int32_t GetCurrentPosition(std::shared_ptr<EulerAngles> &eulerAngles);
    int32_t GetRotationLimit(RotateDegreeLimit &rotationLimit);
    int32_t SetMechCameraTrackingFrame(const std::shared_ptr<TrackingFrameParams> trackingFrameParams);
    void UpdateTrackingDfxInfo(const std::shared_ptr<TrackingFrameParams> trackingFrameParams);
    void SetAutoCentering(bool isAutoCentering);
    int32_t GetMechCameraTrackingEnabled(bool &isEnabled);
    int32_t SetMechCameraTrackingEnabled(bool &isEnabled);
    int32_t SetMechCameraTrackingLayout(const std::shared_ptr<LayoutParams> layoutParams);
    int32_t GetMechCameraTrackingLayout(std::shared_ptr<LayoutParams> &layoutParams);
    int32_t SetMechCameraInfo(const CameraInfoParams &mechCameraInfo);
    int32_t SetMechScreenInfo(const ScreenInfoParams &mechScreenInfo);
    int32_t GetMechBaseInfo(std::shared_ptr<MechBaseInfo> &mechBaseInfo);
    int32_t GetMechCapabilityInfo(std::shared_ptr<MechCapabilityInfo> &mechCapabilityInfo);
    int32_t GetRotationAxesStatus(const int32_t &mechId, RotationAxesStatus &axesStatus);
    int32_t PerformPresetAction(PresetAction action, int32_t delay);
    void MechAttitudeNotify(const std::shared_ptr<CommonRegisterMechPositionInfoCmd> &cmd);
    void MechParamNotify(const std::shared_ptr<CommonRegisterMechStateInfoCmd> &cmd);
    void MechGenericEventNotify(const std::shared_ptr<NormalRegisterMechGenericEventCmd> &cmd);
    void MechCliffInfoNotify(const std::shared_ptr<RegisterMechCliffInfoCmd>& cmd);
    void MechObstacleInfoNotify(const std::shared_ptr<RegisterMechObstacleInfoCmd>& cmd);
    void MechExecutionResultNotify(const std::shared_ptr<RegisterMechControlResultCmd> &cmd);
    void MechWheelZoomNotify(const std::shared_ptr<RegisterMechWheelDataCmd> &cmd);
    void MechButtonEventNotify(const std::shared_ptr<CommonRegisterMechKeyEventCmd> &cmd);
    void MechTrackingStatusNotify(const std::shared_ptr<CommonRegisterMechTrackingEnableCmd> &cmd);
    void UnRegisterNotifyEvent();
    int32_t ActionGimbalFeatureControl(const ActionControlParams &actionControlParams);
    std::string GetDeviceRealName();
    const std::string &TryGetDeviceRealNameSync(uint32_t timeoutMs);

    int32_t Move(uint32_t tokenId, std::string &napiCmdId, const std::shared_ptr<MoveParams> &moveParams);
    int32_t MoveBySpeed(uint32_t tokenId, std::string &napiCmdId, uint16_t duration,
        const std::shared_ptr<SpeedParams> &speedParams);
    int32_t TurnBySpeed(uint32_t tokenId, std::string &napiCmdId, float angleSpeed, uint16_t duration);
    int32_t IsSupportAction(uint32_t tokenId, ActionType actionType, bool &isSupport);
    int32_t DoAction(uint32_t tokenId, std::string &napiCmdId, ActionType actionType);
    std::vector<RotateParam> ConvertMoveParamsToRotateParams(
        const std::shared_ptr<MoveParams>& moveParams);
    bool GetSpeedByGear(SpeedGear gear, int16_t &speed);
    void AppendTurnOnlyParam(std::vector<RotateParam> &result, float angle);
    std::vector<RotateParam> ConvertSpeedParamsToRotateParams(
        const std::shared_ptr<SpeedParams> &speedParams, int32_t duration);
    int32_t SendRotateCommand(uint32_t tokenId, std::string& napiCmdId,
        const std::vector<RotateParam>& rotateParams);
    void SendRotateCommandImpl(uint8_t responseTaskId, uint16_t rotateTaskId,
        const std::vector<RotateParam> &rotateParams);
    void ScheduleCompletionCallback(const MechNapiCommandCallbackInfo& callbackInfo,
        uint32_t totalDuration);
    int32_t CheckWheelSpeedLimit(const std::vector<RotateParam>& rotateParams);
    int32_t ConnectAbility();
    int32_t StartFirstConnectWindow();
    void RegisterAbilityStateChangeListener();
    void UnRegisterAbilityStateChangeListener();
    bool GetIsFirstConnect() const;
    int8_t GetDeviceType() const;
    void SetIsFirstConnect(bool isFirstConnect);
    int32_t GetMechId() const;
    uint64_t GetStrackingTime();
    MechkitControlInfo GetDfxInfo();
    void SetDfxConnectDelay(uint32_t delayTime);
    void UpdateAppForegroundInfo(const AppExecFwk::AppStateData &appStateData);
    void UpdateEndtimeAndCompute();

public:
    bool isFirstConnectedAbilityForground = false;
    bool IsCeliaForeground() const
    {
        return isCeliaForeground_.load();
    }
    void SetCeliaForeground(bool isForeground)
    {
        isCeliaForeground_.store(isForeground);
    }

private:
    void MMIKeyEvent(CameraKeyEvent eventType);
    void JudgingYawLimit(RotateDegreeLimit& limit);
    bool MechJudgeCeliaFront();
    void AbsolutelyEulerAnglesJudgingLimitLocked(EulerAngles& eulerAngles);
    uint8_t CreateResponseTaskId();
    uint16_t CreateRotateTaskId();
    void FormatLimit(RotateDegreeLimit &params);
    bool IsLimited();
    bool IsLimited(const float &negMax, const float &posMax, const float &position);
    void LimitCalculationLocked(EulerAngles& position, RotationAxesStatus& status, bool callback);
    static int64_t GetSysClockTime();
    std::shared_ptr<MMI::KeyEvent> CreateKeyEvent(int32_t keyCode, int32_t keyAction);
    void StartEvent();
    void HandleMechPlacementChange(bool isPhoneOn);
    RotationAxesStatus GetEnabledStatusFromMechMode(MechMode mode);
    void HandlePhoneOff(bool isPhoneOn);
    void HandlePhoneOn(bool isPhoneOn);
    void ProcessPhoneOffForegroundCheck();
    void ProcessPhoneOnForegroundCheck();
    void HandelRotateParam(std::shared_ptr<RotateParam> &rotateParam, bool &willLimitChange);
    void CheckYawDegree(std::shared_ptr<RotateParam> &rotateParam, const RotateDegreeLimit &limit, float yawResult);
    void CheckRollDegree(std::shared_ptr<RotateParam> &rotateParam, const RotateDegreeLimit &limit, float rollResult);
    void CheckPitchDegree(std::shared_ptr<RotateParam> &rotateParam, const RotateDegreeLimit &limit, float pitchResult);
    void HandelRotateSpeedParam(std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam, bool &willLimitChange);
    void CalcPredictedSpeedResults(const EulerAngles &currentPosition,
        const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam, float &yawResult, float &rollResult,
        float &pitchResult);
    void NotifyLimitChangeIfNeeded(bool limitChanged);
    void CheckPitchSpeed(const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam, const RotateDegreeLimit &limit,
        float pitchResult);
    void CheckRollSpeed(const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam, const RotateDegreeLimit &limit,
        float rollResult);
    void CheckYawSpeed(const std::shared_ptr<RotateBySpeedParam> &rotateBySpeedParam, const RotateDegreeLimit &limit,
        float yawResult);
    void SetMechTkEnableNoTarget();
    void TrackingChecker();
    void ProcessTrackingStatus();
    int32_t GetProtocolVer();
    int32_t InitDeviceProtocolInfo();
    void SetProtocolVer();
    void GetMechRealName();
    void GetMechLimitInfo();
    int32_t GetDeviceBaseInfo();
    void GetDeviceCapabilityInfo();
    void GetDeviceStateInfo();
    void UpdateTrackingTime();
    void SetDeviceRealName(const std::string &deviceRealName);
    void GetWheelCapabilityInfo();
    void SetDevicePairingInfo(const uint32_t deviceIdentifier);
    bool IsDesktopScene(const std::vector<AppExecFwk::AppStateData> &list);
    bool IsAiDispatchServiceInForeground(const std::vector<AppExecFwk::AppStateData> &list);
    sptr<AppExecFwk::IAppMgr> GetAppManagerInstance();
    void ConnectServiceExtension(AAFwk::WantParams wantParams);
    void GetWheelMovementCapabilityInfo();
    bool isSupportMoveCapability(ActionType type);
    bool isNeedSendTrackingData(ActionType type);
    int32_t RotateBySpeedV1(std::shared_ptr<RotateBySpeedParam> rotateSpeedParam,
        uint32_t tokenId, std::string napiCmdId);
    int32_t RotateBySpeedV2(std::shared_ptr<RotateBySpeedParam> rotateSpeedParam,
        uint32_t tokenId, std::string napiCmdId);
    std::shared_ptr<CommandBase> ExecuteRotateCommand(const RotateParam &param, uint8_t taskId);
    void PostRotateTimeoutTask(uint8_t taskId, int32_t durationMs);
    std::shared_ptr<CommonSetMechRotationBySpeedCmd> CreateAndSendRotateBySpeedCommand(
        std::shared_ptr<RotateBySpeedParam> rotateSpeedParam, uint8_t responseTaskId);
    std::shared_ptr<CommandBase> CreateDoActionCommand(ActionType actionType);
    void RegisterDoActionCallback(uint8_t taskId, uint32_t tokenId, std::string &napiCmdId,
        ActionType actionType, std::shared_ptr<CommandBase> command, bool needRestoreTracking);
    void HandleDoActionResponse(uint8_t taskId, ActionType actionType,
        std::shared_ptr<CommandBase> command);
    bool StartRestoreTrackingIfNeeded(uint8_t taskId, ActionType actionType, bool needRestoreTracking);
    void NotifyRotationLimitChange(const RotationAxesStatus& limitInfo);
    RotationAxesStatus ParseLimitStatus(uint8_t limitStatus);
    void CreateDoActionTimeoutCallback(uint8_t taskId, bool needRestoreTracking);
    void StartTrackingRestoreMonitor(uint8_t taskId);
    void CheckTrackingRestoreCondition(uint8_t taskId, int64_t deadline);
    ExecResult ExtractMotionControlResult(std::shared_ptr<CommandBase> command);
    ExecResult ExtractRotationTraceResult(std::shared_ptr<CommandBase> command);
    ExecResult ExtractRotationBySpeedResult(std::shared_ptr<CommandBase> command);
    std::shared_ptr<CommandBase> CreateHeadUpCmd();
    std::shared_ptr<CommandBase> CreateHeadDownCmd();
    std::shared_ptr<CommandBase> CreateNodCmd();
    std::shared_ptr<CommandBase> CreateHeadShakeCmd();
    void TrggerMechLocationReport();
    void MechkitFaultInfoReport(const RotateBySpeedParam& rotateSpeedParam);
    void MechkitIntelligentInfoReport(const CameraInfoParams &mechCameraInfo);
    void InitDfxInfo();
    void ResetControlInfo();
    void GetDfxDeviceTypeInfo();
    void DfxGetSendCmdInfo(uint16_t cmdType, uint8_t result);
    ExecResult MapDeviceErrorCodeToExecResult(uint16_t cmdType, uint8_t deviceErrorCode);
    void UpdateSendCmdInfoToDfx();
    void MechkitDfxGetStick(int16_t stickX, int16_t stickY);
private:
    std::shared_ptr<DeviceStatus> deviceStatus_;
    std::mutex deviceStatusMutex_;
    RotationAxesStatus status_{};
    std::mutex statusMutex_;
    std::shared_ptr<TransportSendAdapter> sendAdapter_;

    std::vector<uint16_t> notifyListenerType_;
    std::mutex notifyListenerMutex_;
    int32_t mechId_;

    std::map<uint8_t, MechNapiCommandCallbackInfo> seqCallbacks_;
    std::mutex seqCallbackMutex_;

    std::shared_ptr<IMechEventListener> mechEventListener_;
    std::mutex eventListenerMutex_;

    std::thread eventThread_;
    std::condition_variable eventCon_;
    std::mutex eventMutex_;
    std::shared_ptr<OHOS::AppExecFwk::EventHandler> eventHandler_ = nullptr;
    int32_t wheelFilterCnt_ = 0;
    int32_t wheelCorretCnt_ = 0;
    std::shared_mutex taskIdMutex_;
    uint8_t lastTaskId_ = 0;
    CommandFactory factory;

    // tracking state manager
    std::chrono::steady_clock::time_point lastTrackingFrameTime_;
    std::unique_ptr<std::thread> trackingCheckerThread_;
    std::atomic<bool> startTrackingChecker_;

    // DoAction task tracking state
    uint8_t activeDoActionTaskId_ = 0;
    std::mutex activeTaskIdMutex_;

    // wheel head-center restore monitor state
    bool wheelCenterRestoreActive_ = false;
    uint8_t wheelCenterRestoreTaskId_ = 0;

    std::condition_variable deviceRealNameVisitCon_;
    std::mutex deviceRealNameVisitMutex_;
    std::string deviceRealName_;
    volatile uint8_t protocolVer_ = 0x00;
    std::condition_variable protocolVerCon_;
    std::mutex protocolVerMutex_;

    DeviceBaseInfo deviceBaseInfo_;
    DeviceCapabilityInfo deviceCapabilityInfo_;
    WheelCapabilityInfo wheelCapabilityInfo_;
    std::mutex wheelCapabilityInfoMutex_;
    uint16_t taskId_ = 1;
    std::atomic<bool> SetMechCameraInfo_ = false;
    std::atomic<bool> setMechScreenInfo_ = false;
    std::atomic<bool> needSendTrackingData_ = true;
    std::atomic<bool> isAutoCentering_ = false;

    std::mutex deviceBaseInfoMutex_;
    std::condition_variable deviceBaseInfoCon_;
    bool deviceBaseInfoReady_ = false;
    std::atomic<bool> isFirstConnect_{false};
    std::atomic<bool> isCeliaForeground_{false};
    bool isFirstConnectWheelBase_ = false;
    uint32_t deviceIdentifier_ = 0x00000000;
    sptr<AppExecFwk::IApplicationStateObserver> appChangeListener_;
    std::set<AppForegroundInfo> appForegroundInfos_;
    std::mutex appForegroundInfoMutex_;
    uint64_t trackingTime_ = 0;
    MechkitControlInfo controlInfo_ = {0};
    std::mutex controlInfoMutex_;
    std::vector<SendCmdInfo> sendCmdInfo_;
    std::mutex sendCmdInfoMutex_;
};

class MechEventListenerImpl : public IMechEventListener {
public:
    MechEventListenerImpl(std::shared_ptr<MotionManager> motionManager);
    ~MechEventListenerImpl();
    void MechAttitudeNotify(const std::shared_ptr<CommonRegisterMechPositionInfoCmd> &cmd) override;
    void MechButtonEventNotify(const std::shared_ptr<CommonRegisterMechKeyEventCmd> &cmd) override;
    void MechParamNotify(const std::shared_ptr<CommonRegisterMechStateInfoCmd> &cmd) override;
    void MechGenericEventNotify(const std::shared_ptr<NormalRegisterMechGenericEventCmd>& cmd) override;
    void MechCliffInfoNotify(const std::shared_ptr<RegisterMechCliffInfoCmd>& cmd) override;
    void MechObstacleInfoNotify(const std::shared_ptr<RegisterMechObstacleInfoCmd>& cmd) override;
    void MechExecutionResultNotify(const std::shared_ptr<RegisterMechControlResultCmd> &cmd) override;
    void MechWheelZoomNotify(const std::shared_ptr<RegisterMechWheelDataCmd> &cmd) override;
    void MechTrackingStatusNotify(const std::shared_ptr<CommonRegisterMechTrackingEnableCmd> &cmd) override;

private:
    std::shared_ptr<MotionManager> motionManager_;
};

class AbilityStateListener : public AppExecFwk::ApplicationStateObserverStub {
public:
    AbilityStateListener(std::shared_ptr<MotionManager> motionManager);
    ~AbilityStateListener();

    void OnAbilityStateChanged(const AppExecFwk::AbilityStateData &abilityStateData) override;
    void OnAppStateChanged(const AppExecFwk::AppStateData &appStateData) override;

private:
    std::shared_ptr<MotionManager> motionManager_;
};
} // namespace MechBodyController
} // namespace OHOS
#endif // OHOS_EB_MOTION_MANAGER_H
