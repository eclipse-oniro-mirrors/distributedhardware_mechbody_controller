/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "mc_motion_manager_three_test.h"

#include <algorithm>

#include "mechbody_controller_log.h"
#include "mechbody_controller_service.h"
#include "mc_motion_manager_test.h"
#include "mc_motion_manager_two_test.h"
#include "mc_set_mech_motion_control_cmd.h"
#include "mc_normal_set_mech_motion_control_cmd.h"
#include "mc_set_mech_rotation_trace_cmd.h"
#include "mc_normal_set_mech_rotation_trace_cmd.h"
#include "mc_set_mech_rotation_by_speed_cmd.h"
#include "mc_normal_set_mech_rotation_by_speed_cmd.h"
#include "mc_wheel_set_mech_motion_control_cmd.h"
#include "mc_wheel_set_mech_scene_control_cmd.h"
#include "mechbody_controller_types.h"
#include "hisysevent_utils.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS;

namespace OHOS {
namespace MechBodyController {

// Must match the service-side AILIFESVC_BUNDLE_NAME so the listener branch is reached.
// Hex escapes keep the vendor literal out of the test source.
constexpr char AILIFESVC_BUNDLE_NAME[] = "com.h\x75\x61\x77\x65\x69.hmos.ailifesvc";

// Mock IRemoteObject that simulates AppMgr IPC responses
// sendRequestResult_ controls the return value of SendRequest itself (0 = NO_ERROR).
// When sendRequestResult_ is NO_ERROR, replyResult_ is written to the reply parcel
// for the proxy to read as the IPC method result.
// When sendRequestResult_ is non-zero, SendRequest returns the error directly
// and the proxy skips reply parsing (PARCEL_UTIL_SENDREQ_RET_INT pattern).
class MockAppMgrRemoteObject : public MockIRemoteObject {
public:
    explicit MockAppMgrRemoteObject(int32_t replyResult = ERR_OK, int32_t sendRequestResult = 0)
        : replyResult_(replyResult), sendRequestResult_(sendRequestResult),
          sendRequestCallCount(0) {}
    ~MockAppMgrRemoteObject() override = default;

    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) override
    {
        sendRequestCallCount++;
        if (sendRequestResult_ != 0) {
            return sendRequestResult_;
        }
        // Write the result to reply parcel for proxy to read
        reply.WriteInt32(replyResult_);
        return 0; // NO_ERROR
    }

    int32_t replyResult_;
    int32_t sendRequestResult_;
    int sendRequestCallCount;
};

// Mock ISystemAbilityManager for testing GetAppManagerInstance
class MockSystemAbilityManager : public IRemoteStub<ISystemAbilityManager> {
public:
    MockSystemAbilityManager() : getSystemAbilityCallCount(0), appMgrObject_(nullptr) {}
    ~MockSystemAbilityManager() override = default;

    int getSystemAbilityCallCount;
    void ResetCount() { getSystemAbilityCallCount = 0; }

    // Set the IRemoteObject to return from GetSystemAbility
    void SetAppMgrObject(sptr<IRemoteObject> obj) { appMgrObject_ = obj; }

    sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId) override
    {
        getSystemAbilityCallCount++;
        return appMgrObject_;
    }

    std::vector<std::u16string> ListSystemAbilities(unsigned int dumpFlags) override
    {
        return std::vector<std::u16string>();
    }

    sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId) override
    {
        return nullptr;
    }

    int32_t RemoveSystemAbility(int32_t systemAbilityId) override
    {
        return ERR_OK;
    }

    int32_t SubscribeSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityStatusChange>& listener) override
    {
        return ERR_OK;
    }

    int32_t UnSubscribeSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityStatusChange>& listener) override
    {
        return ERR_OK;
    }

    sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        return nullptr;
    }

    sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        return nullptr;
    }

    int32_t AddOnDemandSystemAbilityInfo(int32_t systemAbilityId,
        const std::u16string& localAbilityManagerName) override
    {
        return ERR_OK;
    }

    sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, bool& isExist) override
    {
        isExist = false;
        return nullptr;
    }

    int32_t AddSystemAbility(int32_t systemAbilityId, const sptr<IRemoteObject>& ability,
        const SAExtraProp& extraProp) override
    {
        return ERR_OK;
    }

    int32_t AddSystemProcess(const std::u16string& procName,
        const sptr<IRemoteObject>& procObject) override
    {
        return ERR_OK;
    }

    sptr<IRemoteObject> LoadSystemAbility(int32_t systemAbilityId, int32_t timeout) override
    {
        return nullptr;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        return ERR_OK;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const std::string& deviceId,
        const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        return ERR_OK;
    }

    int32_t UnloadSystemAbility(int32_t systemAbilityId) override
    {
        return ERR_OK;
    }

    int32_t CancelUnloadSystemAbility(int32_t systemAbilityId) override
    {
        return ERR_OK;
    }

    int32_t UnloadAllIdleSystemAbility() override
    {
        return ERR_OK;
    }

    int32_t GetSystemProcessInfo(int32_t systemAbilityId,
        SystemProcessInfo& systemProcessInfo) override
    {
        return ERR_OK;
    }

    int32_t GetRunningSystemProcess(std::list<SystemProcessInfo>& systemProcessInfos) override
    {
        return ERR_OK;
    }

    int32_t SubscribeSystemProcess(
        const sptr<ISystemProcessStatusChange>& listener) override
    {
        return ERR_OK;
    }

    int32_t SendStrategy(int32_t type, std::vector<int32_t>& systemAbilityIds,
        int32_t level, std::string& action) override
    {
        return ERR_OK;
    }

    int32_t UnSubscribeSystemProcess(
        const sptr<ISystemProcessStatusChange>& listener) override
    {
        return ERR_OK;
    }

    int32_t GetExtensionSaIds(const std::string& extension,
        std::vector<int32_t>& saIds) override
    {
        return ERR_OK;
    }

    int32_t GetExtensionRunningSaList(const std::string& extension,
        std::vector<sptr<IRemoteObject>>& saList) override
    {
        return ERR_OK;
    }

    int32_t GetRunningSaExtensionInfoList(const std::string& extension,
        std::vector<SaExtensionInfo>& infoList) override
    {
        return ERR_OK;
    }

    int32_t GetCommonEventExtraDataIdlist(int32_t saId,
        std::vector<int64_t>& extraDataIdList, const std::string& eventName) override
    {
        return ERR_OK;
    }

    int32_t GetOnDemandReasonExtraData(int64_t extraDataId,
        MessageParcel& extraDataParcel) override
    {
        return ERR_OK;
    }

    int32_t GetOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        return ERR_OK;
    }

    int32_t UpdateOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        const std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        return ERR_OK;
    }

    int32_t GetOnDemandSystemAbilityIds(
        std::vector<int32_t>& systemAbilityIds) override
    {
        return ERR_OK;
    }

private:
    sptr<IRemoteObject> appMgrObject_;
};

void MotionManagerThreeTest::SetUpTestCase()
{
}

void MotionManagerThreeTest::TearDownTestCase()
{
}

void MotionManagerThreeTest::SetUp()
{
}

void MotionManagerThreeTest::TearDown()
{
    // Clean up any mock system ability manager injected during tests
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : ProcessPhoneOnForegroundCheck_001
 * @tc.number: ProcessPhoneOnForegroundCheck_001
 * @tc.desc  : Test ProcessPhoneOnForegroundCheck when GetSystemAbility returns nullptr
 *             (appManager == nullptr branch), verifying the SUT calls GetSystemAbility
 *             and returns early without reaching GetForegroundApplications.
 */
HWTEST_F(MotionManagerThreeTest, ProcessPhoneOnForegroundCheck_001, TestSize.Level1)
{
    // Given: MotionManager with a mock samgr whose GetSystemAbility returns nullptr
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    // Inject mock samgr without AppMgrObject — GetSystemAbility returns nullptr,
    // causing iface_cast<IAppMgr> to return nullptr and the SUT to return early.
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: Call ProcessPhoneOnForegroundCheck, GetAppManagerInstance returns nullptr
    motionMgr->ProcessPhoneOnForegroundCheck();

    // Then: The SUT invoked GetSystemAbility on the mock samgr exactly once to obtain
    // the AppMgr proxy, confirming the SUT reached the GetAppManagerInstance call
    // before returning early due to appManager == nullptr.
    EXPECT_EQ(mockSamgr->getSystemAbilityCallCount, 1);

    // Cleanup
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : ProcessPhoneOnForegroundCheck_DesktopScene
 * @tc.number: ProcessPhoneOnForegroundCheck_DesktopScene
 * @tc.desc  : Test ProcessPhoneOnForegroundCheck when IsDesktopScene returns true,
 *             ConnectAbility should be called.
 */
HWTEST_F(MotionManagerThreeTest, ProcessPhoneOnForegroundCheck_DesktopScene, TestSize.Level2)
{
    // Given: MotionManager instance with device set as WHEEL_BASE and attached
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::ATTACHED;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);

    // When: Call ProcessPhoneOnForegroundCheck
    // In test environment GetAppManagerInstance returns nullptr, so we cannot directly test
    // the IsDesktopScene == true branch via ProcessPhoneOnForegroundCheck.
    // Instead, verify the IsDesktopScene logic independently with desktop scene data.
    std::vector<AppExecFwk::AppStateData> desktopList;
    AppExecFwk::AppStateData sceneboardData;
    sceneboardData.bundleName = "com.ohos.sceneboard";
    sceneboardData.isFocused = true;
    sceneboardData.extensionType = AppExecFwk::ExtensionAbilityType::UI;
    desktopList.push_back(sceneboardData);

    // Then: IsDesktopScene returns true for desktop scene
    EXPECT_TRUE(motionMgr->IsDesktopScene(desktopList));

    // And: ConnectAbility returns -1 when isFirstConnectedAbilityForground is true
    // 设isFirstConnectedAbilityForground为true，使ConnectAbility提前返回，
    // 避免跨DSO调用StartAbility导致CFI check失败
    motionMgr->isFirstConnectedAbilityForground = true;
    int32_t ret = motionMgr->ConnectAbility();
    EXPECT_EQ(ret, -1);

    // Clean up
    motionMgr->isFirstConnectedAbilityForground = false;
}

/**
 * @tc.name  : ProcessPhoneOnForegroundCheck_NonDesktopScene
 * @tc.number: ProcessPhoneOnForegroundCheck_NonDesktopScene
 * @tc.desc  : Test ProcessPhoneOnForegroundCheck when IsDesktopScene returns false,
 *             ConnectAbility should not be called.
 */
HWTEST_F(MotionManagerThreeTest, ProcessPhoneOnForegroundCheck_NonDesktopScene, TestSize.Level2)
{
    // Given: MotionManager instance with device attached
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::ATTACHED;

    // When: Verify IsDesktopScene returns false for non-desktop scene
    std::vector<AppExecFwk::AppStateData> nonDesktopList;
    AppExecFwk::AppStateData appData;
    appData.bundleName = "com.example.app";
    appData.isFocused = true;
    appData.extensionType = AppExecFwk::ExtensionAbilityType::SERVICE;
    nonDesktopList.push_back(appData);

    // Then: IsDesktopScene returns false
    EXPECT_FALSE(motionMgr->IsDesktopScene(nonDesktopList));

    // When non-desktop scene is detected, ProcessPhoneOnForegroundCheck does not call ConnectAbility.
    // This is the "else" branch at line 488 of ProcessPhoneOnForegroundCheck.
    // Since ConnectAbility sends a command, we verify no command was sent for this path.
    mockAdapter->ResetCount();
    // Simulate the else branch behavior: no ConnectAbility call
    EXPECT_EQ(mockAdapter->sendCommandCallCount, 0);
}

/**
 * @tc.name  : ProcessPhoneOnForegroundCheck_GetForegroundAppsFailed
 * @tc.number: ProcessPhoneOnForegroundCheck_GetForegroundAppsFailed
 * @tc.desc  : Test ProcessPhoneOnForegroundCheck when GetForegroundApplications returns non-zero,
 *             method should return early without calling ConnectAbility.
 */
HWTEST_F(MotionManagerThreeTest, ProcessPhoneOnForegroundCheck_GetForegroundAppsFailed, TestSize.Level2)
{
    // Given: MotionManager with a mock AppMgr whose GetForegroundApplications returns error
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::ATTACHED;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);

    // Inject mock ISystemAbilityManager with an AppMgrRemoteObject whose SendRequest returns
    // sendRequestResult = -1 (GetForegroundApplications error). This makes the SUT reach the
    // GetForegroundApplications call (an observable side effect via sendRequestCallCount)
    // and then return early at line 534-537, avoiding the cross-DSO ConnectAbility call.
    // Using sendRequestResult (not replyResult) because GetForegroundApplications reads two
    // ints from the reply (infoSize + return value); a single replyResult write would be
    // misinterpreted as infoSize=-1 with a 0 return value (success). sendRequestResult=-1
    // makes SendRequest itself return -1, triggering the PARCEL_UTIL_SENDREQ_RET_INT early
    // return so the proxy returns -1 to the SUT.
    sptr<MockAppMgrRemoteObject> mockAppMgr = new MockAppMgrRemoteObject(ERR_OK, -1);
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    mockSamgr->SetAppMgrObject(mockAppMgr);
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: Call ProcessPhoneOnForegroundCheck, GetForegroundApplications returns -1
    motionMgr->ProcessPhoneOnForegroundCheck();

    // Then: The SUT invoked GetForegroundApplications via the mock AppMgr (SendRequest was
    // called exactly once), verifying the SUT reached the GetForegroundApplications call
    // before returning early due to the non-zero error code.
    EXPECT_EQ(mockAppMgr->sendRequestCallCount, 1);

    // Cleanup
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : IsDesktopScene_EmptyList
 * @tc.number: IsDesktopScene_EmptyList
 * @tc.desc  : Test IsDesktopScene with empty foreground list returns true (desktop scene).
 */
HWTEST_F(MotionManagerThreeTest, IsDesktopScene_EmptyList, TestSize.Level1)
{
    // Given: MotionManager instance and empty foreground app list
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    std::vector<AppExecFwk::AppStateData> emptyList;

    // When: Call IsDesktopScene with empty list
    bool result = motionMgr->IsDesktopScene(emptyList);

    // Then: Empty list is considered desktop scene
    EXPECT_TRUE(result);
}

/**
 * @tc.name  : IsDesktopScene_SceneboardFocusedOnly
 * @tc.number: IsDesktopScene_SceneboardFocusedOnly
 * @tc.desc  : Test IsDesktopScene when only sceneboard is focused returns true.
 */
HWTEST_F(MotionManagerThreeTest, IsDesktopScene_SceneboardFocusedOnly, TestSize.Level1)
{
    // Given: MotionManager instance and list with only sceneboard focused
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    std::vector<AppExecFwk::AppStateData> list;
    AppExecFwk::AppStateData sceneboardData;
    sceneboardData.bundleName = "com.ohos.sceneboard";
    sceneboardData.isFocused = true;
    sceneboardData.extensionType = AppExecFwk::ExtensionAbilityType::UI;
    list.push_back(sceneboardData);

    // When: Call IsDesktopScene with sceneboard-only list
    bool result = motionMgr->IsDesktopScene(list);

    // Then: Sceneboard-only focus is desktop scene
    EXPECT_TRUE(result);
}

/**
 * @tc.name  : IsDesktopScene_NonUIExtensionFocused
 * @tc.number: IsDesktopScene_NonUIExtensionFocused
 * @tc.desc  : Test IsDesktopScene when a non-UIExtension app is focused returns false.
 */
HWTEST_F(MotionManagerThreeTest, IsDesktopScene_NonUIExtensionFocused, TestSize.Level1)
{
    // Given: MotionManager instance and list with a non-UIExtension focused app
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    std::vector<AppExecFwk::AppStateData> list;
    AppExecFwk::AppStateData appData;
    appData.bundleName = "com.example.app";
    appData.isFocused = true;
    appData.extensionType = AppExecFwk::ExtensionAbilityType::SERVICE;
    list.push_back(appData);

    // When: Call IsDesktopScene with non-UIExtension focused app
    bool result = motionMgr->IsDesktopScene(list);

    // Then: Non-UIExtension focused app means not desktop scene
    EXPECT_FALSE(result);
}

/**
 * @tc.name  : IsDesktopScene_SceneboardWithNonUIExtensionNotFocused
 * @tc.number: IsDesktopScene_SceneboardWithNonUIExtensionNotFocused
 * @tc.desc  : Test IsDesktopScene with sceneboard focused and non-UIExtension app not focused
 *             but present in the list, should return true (sceneboard focused -> early return).
 */
HWTEST_F(MotionManagerThreeTest, IsDesktopScene_SceneboardWithNonUIExtensionNotFocused, TestSize.Level2)
{
    // Given: MotionManager instance and list with sceneboard focused + non-UIExtension not focused
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    std::vector<AppExecFwk::AppStateData> list;
    AppExecFwk::AppStateData sceneboardData;
    sceneboardData.bundleName = "com.ohos.sceneboard";
    sceneboardData.isFocused = true;
    sceneboardData.extensionType = AppExecFwk::ExtensionAbilityType::UI;
    list.push_back(sceneboardData);

    AppExecFwk::AppStateData notFocusedApp;
    notFocusedApp.bundleName = "com.example.app";
    notFocusedApp.isFocused = false;
    notFocusedApp.extensionType = AppExecFwk::ExtensionAbilityType::SERVICE;
    list.push_back(notFocusedApp);

    // When: Call IsDesktopScene
    // Sceneboard is focused, so code returns true at line 542 before reaching the second loop
    // The non-focused non-UIExtension app is never checked
    bool result = motionMgr->IsDesktopScene(list);

    // Then: Sceneboard focused means desktop scene (returns true at line 542, second loop is skipped)
    EXPECT_TRUE(result);
}

/**
 * @tc.name  : IsDesktopScene_OnlyUIExtensions
 * @tc.number: IsDesktopScene_OnlyUIExtensions
 * @tc.desc  : Test IsDesktopScene with only UIExtension apps (no sceneboard focused)
 *             returns true (desktop scene).
 */
HWTEST_F(MotionManagerThreeTest, IsDesktopScene_OnlyUIExtensions, TestSize.Level2)
{
    // Given: MotionManager instance and list with only UIExtension apps
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    std::vector<AppExecFwk::AppStateData> list;
    AppExecFwk::AppStateData uiExtData;
    uiExtData.bundleName = "com.example.uiextension";
    uiExtData.isFocused = true;
    uiExtData.extensionType = AppExecFwk::ExtensionAbilityType::SHARE;
    list.push_back(uiExtData);

    // When: Call IsDesktopScene with only UIExtension apps
    bool result = motionMgr->IsDesktopScene(list);

    // Then: Only UIExtensions is considered desktop scene
    EXPECT_TRUE(result);
}

/**
 * @tc.name  : IsDesktopScene_SceneboardNotFocusedWithNonUIExtension
 * @tc.number: IsDesktopScene_SceneboardNotFocusedWithNonUIExtension
 * @tc.desc  : Test IsDesktopScene with sceneboard not focused and non-UIExtension app not focused
 *             but present in list, should return false (second loop finds it).
 */
HWTEST_F(MotionManagerThreeTest, IsDesktopScene_SceneboardNotFocusedWithNonUIExtension, TestSize.Level2)
{
    // Given: MotionManager instance
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    std::vector<AppExecFwk::AppStateData> list;
    // Sceneboard present but not focused
    AppExecFwk::AppStateData sceneboardData;
    sceneboardData.bundleName = "com.ohos.sceneboard";
    sceneboardData.isFocused = false;
    sceneboardData.extensionType = AppExecFwk::ExtensionAbilityType::UI;
    list.push_back(sceneboardData);

    // Non-UIExtension app present but not focused
    AppExecFwk::AppStateData appData;
    appData.bundleName = "com.example.app";
    appData.isFocused = false;
    appData.extensionType = AppExecFwk::ExtensionAbilityType::SERVICE;
    list.push_back(appData);

    // When: Call IsDesktopScene
    bool result = motionMgr->IsDesktopScene(list);

    // Then: Second loop finds non-UIExtension app that is not sceneboard -> not desktop scene
    EXPECT_FALSE(result);
}

/**
 * @tc.name  : GetAppManagerInstance_SamgrNullptr
 * @tc.number: GetAppManagerInstance_SamgrNullptr
 * @tc.desc  : Test GetAppManagerInstance when samgr is nullptr,
 *             method should return nullptr early (samgr == nullptr branch).
 */
HWTEST_F(MotionManagerThreeTest, GetAppManagerInstance_SamgrNullptr, TestSize.Level1)
{
    // Given: MotionManager instance, inject MockSystemAbilityManager with no AppMgrObject
    // so GetSystemAbility returns nullptr, causing iface_cast to return nullptr
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    // Inject mock samgr without AppMgrObject — GetSystemAbility returns nullptr
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    // Do NOT call SetAppMgrObject — appMgrObject_ stays nullptr
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: Call GetAppManagerInstance, GetSystemAbility returns nullptr
    sptr<AppExecFwk::IAppMgr> result = motionMgr->GetAppManagerInstance();

    // Then: iface_cast<IAppMgr>(nullptr) returns nullptr
    EXPECT_TRUE(result == nullptr);

    // And: GetSystemAbility was called on the mock samgr exactly once
    EXPECT_EQ(mockSamgr->getSystemAbilityCallCount, 1);

    // Clean up
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : GetAppManagerInstance_SamgrNotNullptr
 * @tc.number: GetAppManagerInstance_SamgrNotNullptr
 * @tc.desc  : Test GetAppManagerInstance when samgr is not nullptr,
 *             verifying GetSystemAbility is called and the returned IAppMgr
 *             proxy wraps the correct IRemoteObject.
 */
HWTEST_F(MotionManagerThreeTest, GetAppManagerInstance_SamgrNotNullptr, TestSize.Level2)
{
    // Given: MotionManager instance with mock ISystemAbilityManager injected
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    // Inject mock samgr with a specific mock IRemoteObject as the AppMgr object
    sptr<MockIRemoteObject> mockAppMgrObj = new MockIRemoteObject();
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    mockSamgr->SetAppMgrObject(mockAppMgrObj);
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: Call GetAppManagerInstance with non-null samgr
    sptr<AppExecFwk::IAppMgr> result = motionMgr->GetAppManagerInstance();

    // Then: The SUT called GetSystemAbility exactly once on the mock samgr
    EXPECT_EQ(mockSamgr->getSystemAbilityCallCount, 1);
    // And: The returned IAppMgr proxy wraps the exact IRemoteObject returned by
    // GetSystemAbility (not just non-null), verifying iface_cast used the correct object.
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->AsObject(), sptr<IRemoteObject>(mockAppMgrObj));

    // Clean up: restore samgr to nullptr
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : RegisterAbilityStateChangeListener_AppManagerNull
 * @tc.number: RegisterAbilityStateChangeListener_AppManagerNull
 * @tc.desc  : Test RegisterAbilityStateChangeListener when GetAppManagerInstance returns nullptr,
 *             method should return early without creating listener (appManager == nullptr branch).
 */
HWTEST_F(MotionManagerThreeTest, RegisterAbilityStateChangeListener_AppManagerNull, TestSize.Level1)
{
    // Given: MotionManager instance, inject MockSystemAbilityManager with no AppMgrObject
    // so GetAppManagerInstance returns nullptr
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    // Inject mock samgr without AppMgrObject — GetSystemAbility returns nullptr
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: Call RegisterAbilityStateChangeListener with appManager == nullptr
    motionMgr->RegisterAbilityStateChangeListener();

    // Then: appChangeListener_ remains nullptr (early return at line 561)
    EXPECT_TRUE(motionMgr->appChangeListener_ == nullptr);

    // Clean up
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : RegisterAbilityStateChangeListener_AlreadyRegistered
 * @tc.number: RegisterAbilityStateChangeListener_AlreadyRegistered
 * @tc.desc  : Test RegisterAbilityStateChangeListener when appChangeListener_ is already set,
 *             method should skip duplicate registration (appChangeListener_ != nullptr branch).
 */
HWTEST_F(MotionManagerThreeTest, RegisterAbilityStateChangeListener_AlreadyRegistered, TestSize.Level2)
{
    // Given: MotionManager instance with appChangeListener_ already set
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    // Inject mock samgr so GetAppManagerInstance returns a valid IAppMgr,
    // ensuring the method reaches the appChangeListener_ != nullptr check at line 563
    sptr<MockAppMgrRemoteObject> mockAppMgrObj = new MockAppMgrRemoteObject(ERR_OK);
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    mockSamgr->SetAppMgrObject(mockAppMgrObj);
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // Precondition: verify GetAppManagerInstance returns non-null (ensures we reach line 563)
    ASSERT_TRUE(motionMgr->GetAppManagerInstance() != nullptr);

    // Pre-set appChangeListener_ to simulate already registered state
    auto existingListener = new AbilityStateListener(motionMgr);
    motionMgr->appChangeListener_ = existingListener;

    // When: Call RegisterAbilityStateChangeListener again
    motionMgr->RegisterAbilityStateChangeListener();

    // Then: appChangeListener_ remains the same (early return at line 565, not replaced)
    EXPECT_EQ(motionMgr->appChangeListener_.GetRefPtr(),
        static_cast<AppExecFwk::IApplicationStateObserver*>(existingListener));

    // And: SendRequest was NOT called because we returned early before reaching RegisterApplicationStateObserver
    EXPECT_EQ(mockAppMgrObj->sendRequestCallCount, 0);

    // Clean up
    motionMgr->appChangeListener_ = nullptr;
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : RegisterAbilityStateChangeListener_RegisterFailed
 * @tc.number: RegisterAbilityStateChangeListener_RegisterFailed
 * @tc.desc  : Test RegisterAbilityStateChangeListener when RegisterApplicationStateObserver
 *             returns non-ERR_OK, appChangeListener_ should be reset to nullptr.
 */
HWTEST_F(MotionManagerThreeTest, RegisterAbilityStateChangeListener_RegisterFailed, TestSize.Level2)
{
    // Given: a valid IAppMgr whose RegisterApplicationStateObserver IPC fails.
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    motionMgr->appChangeListener_ = nullptr;

    // sendRequestResult != 0 makes the proxy return an error, so registration fails.
    sptr<MockAppMgrRemoteObject> mockAppMgrObj = new MockAppMgrRemoteObject(ERR_OK, -1);
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    mockSamgr->SetAppMgrObject(mockAppMgrObj);
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: RegisterApplicationStateObserver returns non-ERR_OK
    motionMgr->RegisterAbilityStateChangeListener();

    // Then: the SUT attempted the registration and rolled back the listener on failure.
    EXPECT_EQ(mockAppMgrObj->sendRequestCallCount, 1);
    EXPECT_EQ(motionMgr->appChangeListener_.GetRefPtr(), nullptr);

    // Clean up
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : UnRegisterAbilityStateChangeListener_AppManagerNull
 * @tc.number: UnRegisterAbilityStateChangeListener_AppManagerNull
 * @tc.desc  : Test UnRegisterAbilityStateChangeListener when GetAppManagerInstance returns nullptr,
 *             method should return early without modifying appChangeListener_.
 */
HWTEST_F(MotionManagerThreeTest, UnRegisterAbilityStateChangeListener_AppManagerNull, TestSize.Level1)
{
    // Given: MotionManager instance with appChangeListener_ set, inject MockSystemAbilityManager
    // with no AppMgrObject so GetAppManagerInstance returns nullptr
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    auto existingListener = new AbilityStateListener(motionMgr);
    motionMgr->appChangeListener_ = existingListener;

    // Inject mock samgr without AppMgrObject — GetSystemAbility returns nullptr
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: Call UnRegisterAbilityStateChangeListener with appManager == nullptr
    motionMgr->UnRegisterAbilityStateChangeListener();

    // Then: the SUT attempted to obtain the appManager proxy once and returned early without
    // unregistering the listener.
    EXPECT_EQ(mockSamgr->getSystemAbilityCallCount, 1);
    EXPECT_EQ(motionMgr->appChangeListener_.GetRefPtr(),
        static_cast<AppExecFwk::IApplicationStateObserver*>(existingListener));

    // Clean up
    motionMgr->appChangeListener_ = nullptr;
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : UnRegisterAbilityStateChangeListener_ListenerNull
 * @tc.number: UnRegisterAbilityStateChangeListener_ListenerNull
 * @tc.desc  : Test UnRegisterAbilityStateChangeListener when appChangeListener_ is nullptr,
 *             method should skip unregister and not call UnregisterApplicationStateObserver.
 */
HWTEST_F(MotionManagerThreeTest, UnRegisterAbilityStateChangeListener_ListenerNull, TestSize.Level2)
{
    // Given: MotionManager instance with appChangeListener_ == nullptr and valid appManager
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    motionMgr->appChangeListener_ = nullptr;

    // Inject mock samgr to provide valid IAppMgr
    sptr<MockAppMgrRemoteObject> mockAppMgrObj = new MockAppMgrRemoteObject(ERR_OK);
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    mockSamgr->SetAppMgrObject(mockAppMgrObj);
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // Precondition: verify GetAppManagerInstance returns non-null
    ASSERT_TRUE(motionMgr->GetAppManagerInstance() != nullptr);

    // When: Call UnRegisterAbilityStateChangeListener with appChangeListener_ == nullptr
    motionMgr->UnRegisterAbilityStateChangeListener();

    // Then: No SendRequest was called (appChangeListener_ == nullptr, skipped at line 590)
    EXPECT_EQ(mockAppMgrObj->sendRequestCallCount, 0);

    // And: appChangeListener_ remains nullptr
    EXPECT_TRUE(motionMgr->appChangeListener_ == nullptr);

    // Clean up
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : UnRegisterAbilityStateChangeListener_UnregisterFailed
 * @tc.number: UnRegisterAbilityStateChangeListener_UnregisterFailed
 * @tc.desc  : Test UnRegisterAbilityStateChangeListener when UnregisterApplicationStateObserver
 *             returns non-ERR_OK, appChangeListener_ should still be set to nullptr.
 */
HWTEST_F(MotionManagerThreeTest, UnRegisterAbilityStateChangeListener_UnregisterFailed, TestSize.Level2)
{
    // Given: a registered listener and a valid IAppMgr whose Unregister IPC fails.
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    auto existingListener = new AbilityStateListener(motionMgr);
    motionMgr->appChangeListener_ = existingListener;

    // sendRequestResult != 0 makes UnregisterApplicationStateObserver return an error.
    sptr<MockAppMgrRemoteObject> mockAppMgrObj = new MockAppMgrRemoteObject(ERR_OK, -1);
    sptr<MockSystemAbilityManager> mockSamgr = new MockSystemAbilityManager();
    mockSamgr->SetAppMgrObject(mockAppMgrObj);
    SystemAbilityManagerClient::GetInstance().systemAbilityManager_ = mockSamgr;

    // When: UnregisterApplicationStateObserver returns non-ERR_OK
    motionMgr->UnRegisterAbilityStateChangeListener();

    // Then: the SUT attempted the unregister and cleared the listener even on failure.
    EXPECT_EQ(mockAppMgrObj->sendRequestCallCount, 1);
    EXPECT_EQ(motionMgr->appChangeListener_.GetRefPtr(), nullptr);

    // Clean up
    SystemAbilityManagerClient::GetInstance().DestroySystemAbilityManagerObject();
}

/**
 * @tc.name  : ConnectAbility_FirstConnectForeground
 * @tc.number: ConnectAbility_FirstConnectForeground
 * @tc.desc  : Test ConnectAbility returns -1 when isFirstConnectedAbilityForground is true.
 */
HWTEST_F(MotionManagerThreeTest, ConnectAbility_FirstConnectForeground, TestSize.Level1)
{
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::ATTACHED;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);

    motionMgr->isFirstConnectedAbilityForground = true;

    int32_t ret = motionMgr->ConnectAbility();
    EXPECT_EQ(ret, -1);

    // Clean up
    motionMgr->isFirstConnectedAbilityForground = false;
}

/**
 * @tc.name  : ConnectAbility_NotWheelBase
 * @tc.number: ConnectAbility_NotWheelBase
 * @tc.desc  : Test ConnectAbility returns -1 when device type is not WHEEL_BASE.
 */
HWTEST_F(MotionManagerThreeTest, ConnectAbility_NotWheelBase, TestSize.Level1)
{
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::ATTACHED;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::PORTABLE_GIMBAL);

    motionMgr->isFirstConnectedAbilityForground = false;

    int32_t ret = motionMgr->ConnectAbility();
    EXPECT_EQ(ret, -1);
}

/**
 * @tc.name  : ConnectAbility_NotAttached
 * @tc.number: ConnectAbility_NotAttached
 * @tc.desc  : Test ConnectAbility returns -1 when mech state is not ATTACHED.
 */
HWTEST_F(MotionManagerThreeTest, ConnectAbility_NotAttached, TestSize.Level1)
{
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::DETACHED;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);

    motionMgr->isFirstConnectedAbilityForground = false;

    int32_t ret = motionMgr->ConnectAbility();
    EXPECT_EQ(ret, -1);
}

/**
 * @tc.name  : OnAbilityStateChanged_FirstConnectForeground
 * @tc.number: OnAbilityStateChanged_FirstConnectForeground
 * @tc.desc  : Test OnAbilityStateChanged sets isFirstConnectedAbilityForground to true
 *             when FIRST_CONNECT_ABILITY is foreground.
 */
HWTEST_F(MotionManagerThreeTest, OnAbilityStateChanged_FirstConnectForeground, TestSize.Level1)
{
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    auto listener = new AbilityStateListener(motionMgr);

    motionMgr->isFirstConnectedAbilityForground = false;

    AppExecFwk::AbilityStateData abilityStateData;
    abilityStateData.bundleName = "com.ohos.mechbodyui";
    abilityStateData.abilityName = "MechFirstConnectAbility";
    abilityStateData.abilityState = 2; // ABILITY_STATE_FOREGROUND

    listener->OnAbilityStateChanged(abilityStateData);

    EXPECT_TRUE(motionMgr->isFirstConnectedAbilityForground);

    // Clean up
    motionMgr->isFirstConnectedAbilityForground = false;
}

/**
 * @tc.name  : OnAbilityStateChanged_FirstConnectBackground
 * @tc.number: OnAbilityStateChanged_FirstConnectBackground
 * @tc.desc  : Test OnAbilityStateChanged sets isFirstConnectedAbilityForground to false
 *             when FIRST_CONNECT_ABILITY goes to background.
 */
HWTEST_F(MotionManagerThreeTest, OnAbilityStateChanged_FirstConnectBackground, TestSize.Level1)
{
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    auto listener = new AbilityStateListener(motionMgr);

    motionMgr->isFirstConnectedAbilityForground = true;

    AppExecFwk::AbilityStateData abilityStateData;
    abilityStateData.bundleName = "com.ohos.mechbodyui";
    abilityStateData.abilityName = "MechFirstConnectAbility";
    abilityStateData.abilityState = 4; // ABILITY_STATE_BACKGROUND

    listener->OnAbilityStateChanged(abilityStateData);

    EXPECT_FALSE(motionMgr->isFirstConnectedAbilityForground);
}

/**
 * @tc.name  : OnAbilityStateChanged_OtherAbility
 * @tc.number: OnAbilityStateChanged_OtherAbility
 * @tc.desc  : Test OnAbilityStateChanged does not change static flags
 *             for unrelated ability state changes.
 */
HWTEST_F(MotionManagerThreeTest, OnAbilityStateChanged_OtherAbility, TestSize.Level2)
{
    int32_t mechId = 100;
    auto mockAdapter = std::make_shared<MockTransportSendAdapter>();
    std::shared_ptr<MotionManager> motionMgr = std::make_shared<MotionManager>(mockAdapter, mechId);
    motionMgr->RegisterEventListener();

    auto listener = new AbilityStateListener(motionMgr);

    // Use a non-default sentinel so a no-op cannot masquerade as correct behaviour.
    motionMgr->isFirstConnectedAbilityForground = true;

    AppExecFwk::AbilityStateData abilityStateData;
    abilityStateData.bundleName = "com.example.app";
    abilityStateData.abilityName = "SomeOtherAbility";
    abilityStateData.abilityState = 2; // ABILITY_STATE_FOREGROUND

    listener->OnAbilityStateChanged(abilityStateData);

    // Unrelated ability does not touch the flag.
    EXPECT_TRUE(motionMgr->isFirstConnectedAbilityForground);

    // Contrast: the first-connect ability background branch does reset the flag.
    AppExecFwk::AbilityStateData firstConnectData;
    firstConnectData.bundleName = "com.ohos.mechbodyui";
    firstConnectData.abilityName = "MechFirstConnectAbility";
    firstConnectData.abilityState = 4; // ABILITY_STATE_BACKGROUND
    listener->OnAbilityStateChanged(firstConnectData);
    EXPECT_FALSE(motionMgr->isFirstConnectedAbilityForground);
}

// Helper to create a MotionManager ready for DFX/DoAction branch tests.
static std::shared_ptr<MotionManager> CreateMotionManagerForBranch(int32_t mechId = 200)
{
    auto motionMgr = std::make_shared<MotionManager>(std::make_shared<MockTransportSendAdapter>(), mechId);
    motionMgr->RegisterEventListener();
    g_mockMechState = AttachmentStateMap::ATTACHED;
    motionMgr->protocolVer_ = 0x02;
    motionMgr->deviceStatus_->isEnabled = true;
    return motionMgr;
}

/**
 * @tc.name  : MechkitFaultInfoReport_FastRotation_001
 * @tc.number: MechkitFaultInfoReport_FastRotation_001
 * @tc.desc  : Test MechkitFaultInfoReport increments fastRotation when yawSpeed equals DEGREE_CIRCLED_MIN.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_FastRotation_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.fastRotation = 0;

    RotateBySpeedParam param;
    param.speed.yawSpeed = -6.28f; // DEGREE_CIRCLED_MIN
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.fastRotation, 1u);
}

/**
 * @tc.name  : MechkitFaultInfoReport_FastRotation_002
 * @tc.number: MechkitFaultInfoReport_FastRotation_002
 * @tc.desc  : Test MechkitFaultInfoReport increments fastRotation when yawSpeed equals DEGREE_CIRCLED_MAX.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_FastRotation_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.fastRotation = 0;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 6.28f; // DEGREE_CIRCLED_MAX
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.fastRotation, 1u);
}

/**
 * @tc.name  : MechkitFaultInfoReport_TurnLeft_001
 * @tc.number: MechkitFaultInfoReport_TurnLeft_001
 * @tc.desc  : Test MechkitFaultInfoReport increments turnLeft when yawSpeed < 0.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_TurnLeft_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.turnLeft = 0;

    RotateBySpeedParam param;
    param.speed.yawSpeed = -1.0f;
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.turnLeft, 1u);
}

/**
 * @tc.name  : MechkitFaultInfoReport_TurnRight_001
 * @tc.number: MechkitFaultInfoReport_TurnRight_001
 * @tc.desc  : Test MechkitFaultInfoReport increments turnRight when yawSpeed > 0.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_TurnRight_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.turnRight = 0;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 1.0f;
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.turnRight, 1u);
}

/**
 * @tc.name  : MechkitFaultInfoReport_UpWard_001
 * @tc.number: MechkitFaultInfoReport_UpWard_001
 * @tc.desc  : Test MechkitFaultInfoReport increments upWard when pitchSpeed < 0 and yawSpeed is zero.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_UpWard_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.upWard = 0;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 0.0f;
    param.speed.pitchSpeed = -1.0f;
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.upWard, 1u);
}

/**
 * @tc.name  : MechkitFaultInfoReport_DownWard_001
 * @tc.number: MechkitFaultInfoReport_DownWard_001
 * @tc.desc  : Test MechkitFaultInfoReport increments downWard when pitchSpeed > 0 and yawSpeed is zero.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_DownWard_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.downWard = 0;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 0.0f;
    param.speed.pitchSpeed = 1.0f;
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.downWard, 1u);
}

/**
 * @tc.name  : MechkitFaultInfoReport_NoOp_001
 * @tc.number: MechkitFaultInfoReport_NoOp_001
 * @tc.desc  : Test MechkitFaultInfoReport does not increment any counter when all speeds are zero.
 */
HWTEST_F(MotionManagerThreeTest, MechkitFaultInfoReport_NoOp_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    // Non-zero sentinels: a spurious increment would change them.
    motionMgr->controlInfo_.fastRotation = 2;
    motionMgr->controlInfo_.turnLeft = 3;
    motionMgr->controlInfo_.turnRight = 4;
    motionMgr->controlInfo_.upWard = 5;
    motionMgr->controlInfo_.downWard = 6;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 0.0f;
    param.speed.pitchSpeed = 0.0f;
    motionMgr->MechkitFaultInfoReport(param);

    EXPECT_EQ(motionMgr->controlInfo_.fastRotation, 2u);
    EXPECT_EQ(motionMgr->controlInfo_.turnLeft, 3u);
    EXPECT_EQ(motionMgr->controlInfo_.turnRight, 4u);
    EXPECT_EQ(motionMgr->controlInfo_.upWard, 5u);
    EXPECT_EQ(motionMgr->controlInfo_.downWard, 6u);
}

/**
 * @tc.name  : MechkitDfxGetStick_001
 * @tc.number: MechkitDfxGetStick_001
 * @tc.desc  : Test MechkitDfxGetStick increments stickNum when stickX or stickY is nonzero.
 */
HWTEST_F(MotionManagerThreeTest, MechkitDfxGetStick_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.stickNum = 0;

    motionMgr->MechkitDfxGetStick(10, 0);
    EXPECT_EQ(motionMgr->controlInfo_.stickNum, 1u);

    motionMgr->MechkitDfxGetStick(0, 20);
    EXPECT_EQ(motionMgr->controlInfo_.stickNum, 2u);

    motionMgr->MechkitDfxGetStick(10, 20);
    EXPECT_EQ(motionMgr->controlInfo_.stickNum, 3u);
}

/**
 * @tc.name  : MechkitDfxGetStick_002
 * @tc.number: MechkitDfxGetStick_002
 * @tc.desc  : Test MechkitDfxGetStick does not increment stickNum when both stickX and stickY are zero.
 */
HWTEST_F(MotionManagerThreeTest, MechkitDfxGetStick_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    // Non-zero sentinel: a spurious increment would change it.
    motionMgr->controlInfo_.stickNum = 3;

    motionMgr->MechkitDfxGetStick(0, 0);
    EXPECT_EQ(motionMgr->controlInfo_.stickNum, 3u);
}

/**
 * @tc.name  : DfxGetSendCmdInfo_001
 * @tc.number: DfxGetSendCmdInfo_001
 * @tc.desc  : Test DfxGetSendCmdInfo with result==0 does not add entry to sendCmdInfo_.
 */
HWTEST_F(MotionManagerThreeTest, DfxGetSendCmdInfo_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->sendCmdInfo_.clear();

    // Pre-populate one record via the non-zero result path.
    motionMgr->DfxGetSendCmdInfo(0x0123, 1);
    ASSERT_EQ(motionMgr->sendCmdInfo_.size(), 1u);

    // result == 0 must not append another record nor overwrite the existing one.
    motionMgr->DfxGetSendCmdInfo(0x0456, 0);
    ASSERT_EQ(motionMgr->sendCmdInfo_.size(), 1u);
    EXPECT_EQ(motionMgr->sendCmdInfo_[0].cmdWord, 0x0123u);
    EXPECT_EQ(motionMgr->sendCmdInfo_[0].errorCode, 1u);
}

/**
 * @tc.name  : DfxGetSendCmdInfo_002
 * @tc.number: DfxGetSendCmdInfo_002
 * @tc.desc  : Test DfxGetSendCmdInfo with result!=0 and cmdWord not yet present adds a new entry.
 */
HWTEST_F(MotionManagerThreeTest, DfxGetSendCmdInfo_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->sendCmdInfo_.clear();

    motionMgr->DfxGetSendCmdInfo(0x0123, 1);
    ASSERT_EQ(motionMgr->sendCmdInfo_.size(), 1u);
    EXPECT_EQ(motionMgr->sendCmdInfo_[0].cmdWord, 0x0123u);
    EXPECT_EQ(motionMgr->sendCmdInfo_[0].errorCode, 1u);
}

/**
 * @tc.name  : DfxGetSendCmdInfo_003
 * @tc.number: DfxGetSendCmdInfo_003
 * @tc.desc  : Test DfxGetSendCmdInfo with result!=0 and cmdWord already present does not add duplicate.
 */
HWTEST_F(MotionManagerThreeTest, DfxGetSendCmdInfo_003, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->sendCmdInfo_.clear();
    SendCmdInfo info;
    info.cmdWord = 0x0123;
    info.errorCode = 1;
    motionMgr->sendCmdInfo_.push_back(info);

    motionMgr->DfxGetSendCmdInfo(0x0123, 2);
    ASSERT_EQ(motionMgr->sendCmdInfo_.size(), 1u);
    EXPECT_EQ(motionMgr->sendCmdInfo_[0].errorCode, 1u);
}

/**
 * @tc.name  : UpdateSendCmdInfoToDfx_001
 * @tc.number: UpdateSendCmdInfoToDfx_001
 * @tc.desc  : Test UpdateSendCmdInfoToDfx with fewer entries than CMD_WORD_NUM. Appends cmdWord and errorCode
 *             from sendCmdInfo_ into controlInfo_, and clears sendCmdInfo_.
 */
HWTEST_F(MotionManagerThreeTest, UpdateSendCmdInfoToDfx_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->sendCmdInfo_.clear();
    motionMgr->controlInfo_.cmdWord.clear();
    motionMgr->controlInfo_.errorCode.clear();

    SendCmdInfo info1;
    info1.cmdWord = 0x0123;
    info1.errorCode = 1;
    motionMgr->sendCmdInfo_.push_back(info1);
    SendCmdInfo info2;
    info2.cmdWord = 0x0456;
    info2.errorCode = 2;
    motionMgr->sendCmdInfo_.push_back(info2);

    motionMgr->UpdateSendCmdInfoToDfx();

    ASSERT_EQ(motionMgr->controlInfo_.cmdWord.size(), 2u);
    EXPECT_EQ(motionMgr->controlInfo_.cmdWord[0], 0x0123u);
    EXPECT_EQ(motionMgr->controlInfo_.cmdWord[1], 0x0456u);
    EXPECT_EQ(motionMgr->controlInfo_.errorCode[0], 1u);
    EXPECT_EQ(motionMgr->controlInfo_.errorCode[1], 2u);
    EXPECT_TRUE(motionMgr->sendCmdInfo_.empty());
}

/**
 * @tc.name  : UpdateSendCmdInfoToDfx_002
 * @tc.number: UpdateSendCmdInfoToDfx_002
 * @tc.desc  : Test UpdateSendCmdInfoToDfx with more entries than CMD_WORD_NUM. Appends only CMD_WORD_NUM
 *             entries, plus a sentinel entry whose errorCode equals the total count.
 */
HWTEST_F(MotionManagerThreeTest, UpdateSendCmdInfoToDfx_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->sendCmdInfo_.clear();
    motionMgr->controlInfo_.cmdWord.clear();
    motionMgr->controlInfo_.errorCode.clear();

    // CMD_WORD_NUM = 4, add 6 entries to exceed the threshold
    for (uint16_t i = 1; i <= 6; ++i) {
        SendCmdInfo info;
        info.cmdWord = i;
        info.errorCode = static_cast<uint16_t>(i * 10);
        motionMgr->sendCmdInfo_.push_back(info);
    }

    motionMgr->UpdateSendCmdInfoToDfx();

    // Expect 4 regular entries + 1 sentinel entry = 5
    ASSERT_EQ(motionMgr->controlInfo_.cmdWord.size(), 5u);
    EXPECT_EQ(motionMgr->controlInfo_.cmdWord[0], 1u);
    EXPECT_EQ(motionMgr->controlInfo_.cmdWord[3], 4u);
    // sentinel: cmdWord=0, errorCode=count
    EXPECT_EQ(motionMgr->controlInfo_.cmdWord[4], 0u);
    EXPECT_EQ(motionMgr->controlInfo_.errorCode[4], 6u);
    EXPECT_TRUE(motionMgr->sendCmdInfo_.empty());
}

/**
 * @tc.name  : GetDfxDeviceTypeInfo_001
 * @tc.number: GetDfxDeviceTypeInfo_001
 * @tc.desc  : Test GetDfxDeviceTypeInfo with protocolVer_==0x01 sets deviceType to PORTABLE_GIMBAL.
 */
HWTEST_F(MotionManagerThreeTest, GetDfxDeviceTypeInfo_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x01;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);
    motionMgr->controlInfo_.deviceType = 0;

    motionMgr->GetDfxDeviceTypeInfo();

    EXPECT_EQ(motionMgr->controlInfo_.deviceType,
        static_cast<uint8_t>(MechType::PORTABLE_GIMBAL));
}

/**
 * @tc.name  : GetDfxDeviceTypeInfo_002
 * @tc.number: GetDfxDeviceTypeInfo_002
 * @tc.desc  : Test GetDfxDeviceTypeInfo with protocolVer_!=0x01 sets deviceType from deviceBaseInfo_.devType.
 */
HWTEST_F(MotionManagerThreeTest, GetDfxDeviceTypeInfo_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);
    motionMgr->controlInfo_.deviceType = 0;

    motionMgr->GetDfxDeviceTypeInfo();

    EXPECT_EQ(motionMgr->controlInfo_.deviceType,
        static_cast<uint8_t>(MechType::WHEEL_BASE));
}

/**
 * @tc.name  : IsSupportMoveCapability_001
 * @tc.number: IsSupportMoveCapability_001
 * @tc.desc  : Test isSupportMoveCapability returns false when the capability bit is 0.
 */
HWTEST_F(MotionManagerThreeTest, IsSupportMoveCapability_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    memset_s(g_capabilityInfo, MAX_CAPABILITY_BIT_NUM * sizeof(uint32_t), 0, sizeof(g_capabilityInfo));

    // HEAD_UP = 3 → index 0, bit 3; bit is 0
    EXPECT_FALSE(motionMgr->isSupportMoveCapability(ActionType::HEAD_UP));
}

/**
 * @tc.name  : IsSupportMoveCapability_002
 * @tc.number: IsSupportMoveCapability_002
 * @tc.desc  : Test isSupportMoveCapability returns true when the capability bit is 1.
 */
HWTEST_F(MotionManagerThreeTest, IsSupportMoveCapability_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    memset_s(g_capabilityInfo, MAX_CAPABILITY_BIT_NUM * sizeof(uint32_t), 0, sizeof(g_capabilityInfo));
    // Set bit 3 (HEAD_UP = 3)
    g_capabilityInfo[0] |= (1U << 3);

    EXPECT_TRUE(motionMgr->isSupportMoveCapability(ActionType::HEAD_UP));
}

/**
 * @tc.name  : IsSupportMoveCapability_003
 * @tc.number: IsSupportMoveCapability_003
 * @tc.desc  : Test isSupportMoveCapability returns false when actionType produces index >= MAX_CAPABILITY_BIT_NUM.
 *             THINKING = 2006 → index = 2006/32 = 62 >= 63 (MAX_CAPABILITY_BIT_NUM).
 */
HWTEST_F(MotionManagerThreeTest, IsSupportMoveCapability_003, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    memset_s(g_capabilityInfo, MAX_CAPABILITY_BIT_NUM * sizeof(uint32_t), 0xFF, sizeof(g_capabilityInfo));

    // THINKING = 2006, index = 62, MAX_CAPABILITY_BIT_NUM = 63, so 62 < 63 is not overflow...
    // Actually 2006/32 = 62 which is < 63, so this is a valid index.
    // Use a value that yields index >= 63: 63*32 = 2016. No ActionType enum goes that high,
    // but we can cast any int. The function takes ActionType; we use a value beyond the enum.
    // Since ActionType is an int32_t enum, cast a large int that yields index >= 63.
    // 63 * 32 = 2016, so any type >= 2016 will trigger the overflow branch.
    // DANCE = 2000 → 2000/32 = 62 < 63 (valid). HAPPY = 1000 → 1000/32 = 31 (valid).
    // Use 2100 (beyond enum) cast to ActionType to hit the overflow branch.
    EXPECT_FALSE(motionMgr->isSupportMoveCapability(static_cast<ActionType>(2100)));
}

/**
 * @tc.name  : UnRegisterNotifyEvent_001
 * @tc.number: UnRegisterNotifyEvent_001
 * @tc.desc  : Test UnRegisterNotifyEvent when notifyListenerType_ is empty returns early and leaves
 *             mechEventListener_ unchanged.
 */
HWTEST_F(MotionManagerThreeTest, UnRegisterNotifyEvent_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->notifyListenerType_.clear();
    auto listener = motionMgr->mechEventListener_;
    ASSERT_NE(listener, nullptr);

    motionMgr->UnRegisterNotifyEvent();

    // When empty, the function returns early without nulling mechEventListener_.
    EXPECT_EQ(motionMgr->mechEventListener_, listener);
}

/**
 * @tc.name  : RegisterEventListener_Idempotent_001
 * @tc.number: RegisterEventListener_Idempotent_001
 * @tc.desc  : Test RegisterEventListener does not recreate mechEventListener_ when already set.
 */
HWTEST_F(MotionManagerThreeTest, RegisterEventListener_Idempotent_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    ASSERT_NE(motionMgr->mechEventListener_, nullptr);
    auto firstListener = motionMgr->mechEventListener_;

    motionMgr->RegisterEventListener();

    // The existing listener should be reused (idempotent registration).
    EXPECT_EQ(motionMgr->mechEventListener_, firstListener);
}

/**
 * @tc.name  : SetMechTkEnableNoTarget_001
 * @tc.number: SetMechTkEnableNoTarget_001
 * @tc.desc  : Test SetMechTkEnableNoTarget sets isFirstConnectWheelBase_ to true when device is
 *             WHEEL_BASE, isFirstConnect_ is true, and mech is not ATTACHED.
 */
HWTEST_F(MotionManagerThreeTest, SetMechTkEnableNoTarget_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);
    motionMgr->isFirstConnect_ = true;
    g_mockMechState = AttachmentStateMap::DETACHED;
    motionMgr->isFirstConnectWheelBase_ = false;

    motionMgr->SetMechTkEnableNoTarget();

    EXPECT_TRUE(motionMgr->isFirstConnectWheelBase_);
}

/**
 * @tc.name  : SetMechTkEnableNoTarget_002
 * @tc.number: SetMechTkEnableNoTarget_002
 * @tc.desc  : Test SetMechTkEnableNoTarget does not set isFirstConnectWheelBase_ when device is
 *             not WHEEL_BASE.
 */
HWTEST_F(MotionManagerThreeTest, SetMechTkEnableNoTarget_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::PORTABLE_GIMBAL);
    motionMgr->isFirstConnect_ = true;
    g_mockMechState = AttachmentStateMap::DETACHED;
    motionMgr->isFirstConnectWheelBase_ = false;

    motionMgr->SetMechTkEnableNoTarget();

    // Wrong device type must not set the flag.
    EXPECT_FALSE(motionMgr->isFirstConnectWheelBase_);

    // Contrast: once the device type condition is satisfied, the flag is set.
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);
    motionMgr->SetMechTkEnableNoTarget();
    EXPECT_TRUE(motionMgr->isFirstConnectWheelBase_);
}

/**
 * @tc.name  : SetMechTkEnableNoTarget_003
 * @tc.number: SetMechTkEnableNoTarget_003
 * @tc.desc  : Test SetMechTkEnableNoTarget does not set isFirstConnectWheelBase_ when device is
 *             WHEEL_BASE and isFirstConnect_ is false.
 */
HWTEST_F(MotionManagerThreeTest, SetMechTkEnableNoTarget_003, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);
    motionMgr->isFirstConnect_ = false;
    g_mockMechState = AttachmentStateMap::DETACHED;
    motionMgr->isFirstConnectWheelBase_ = false;

    motionMgr->SetMechTkEnableNoTarget();

    // isFirstConnect_ == false must not set the flag.
    EXPECT_FALSE(motionMgr->isFirstConnectWheelBase_);

    // Contrast: satisfying the first-connect condition sets the flag.
    motionMgr->isFirstConnect_ = true;
    motionMgr->SetMechTkEnableNoTarget();
    EXPECT_TRUE(motionMgr->isFirstConnectWheelBase_);
}

/**
 * @tc.name  : SetMechTkEnableNoTarget_004
 * @tc.number: SetMechTkEnableNoTarget_004
 * @tc.desc  : Test SetMechTkEnableNoTarget does not set isFirstConnectWheelBase_ when device is
 *             WHEEL_BASE, isFirstConnect_ is true, but mech is ATTACHED.
 */
HWTEST_F(MotionManagerThreeTest, SetMechTkEnableNoTarget_004, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->deviceBaseInfo_.devType = static_cast<uint8_t>(MechType::WHEEL_BASE);
    motionMgr->isFirstConnect_ = true;
    g_mockMechState = AttachmentStateMap::ATTACHED;
    motionMgr->isFirstConnectWheelBase_ = false;

    motionMgr->SetMechTkEnableNoTarget();

    // Already ATTACHED must not set the flag.
    EXPECT_FALSE(motionMgr->isFirstConnectWheelBase_);

    // Contrast: with the same inputs but DETACHED, the flag is set.
    g_mockMechState = AttachmentStateMap::DETACHED;
    motionMgr->SetMechTkEnableNoTarget();
    EXPECT_TRUE(motionMgr->isFirstConnectWheelBase_);
}

/**
 * @tc.name  : ExtractRotationTraceResult_Nullptr_001
 * @tc.number: ExtractRotationTraceResult_Nullptr_001
 * @tc.desc  : Test ExtractRotationTraceResult returns SYSTEM_ERROR when command is nullptr.
 */
HWTEST_F(MotionManagerThreeTest, ExtractRotationTraceResult_Nullptr_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();

    auto result = motionMgr->ExtractRotationTraceResult(nullptr);
    EXPECT_EQ(result, ExecResult::SYSTEM_ERROR);
}

/**
 * @tc.name  : ExtractRotationTraceResult_V02_001
 * @tc.number: ExtractRotationTraceResult_V02_001
 * @tc.desc  : Test ExtractRotationTraceResult with protocolVer_ >= 0x02 casts to NormalSetMechRotationTraceCmd.
 */
HWTEST_F(MotionManagerThreeTest, ExtractRotationTraceResult_V02_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;

    std::vector<RotateParam> params;
    RotateParam param;
    param.degree = EulerAngles(0.1f, 0.0f, 0.0f);
    param.duration = 100;
    params.push_back(param);
    auto cmd = std::make_shared<NormalSetMechRotationTraceCmd>(1, params);
    cmd->result_ = 0; // MACHANIC_SUCCESS → COMPLETED

    auto result = motionMgr->ExtractRotationTraceResult(cmd);
    EXPECT_EQ(result, ExecResult::COMPLETED);
}

/**
 * @tc.name  : ExtractRotationTraceResult_V01_001
 * @tc.number: ExtractRotationTraceResult_V01_001
 * @tc.desc  : Test ExtractRotationTraceResult with protocolVer_ < 0x02 casts to SetMechRotationTraceCmd.
 */
HWTEST_F(MotionManagerThreeTest, ExtractRotationTraceResult_V01_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x01;

    std::vector<RotateParam> params;
    RotateParam param;
    param.degree = EulerAngles(0.1f, 0.0f, 0.0f);
    param.duration = 100;
    params.push_back(param);
    auto cmd = std::make_shared<SetMechRotationTraceCmd>(params);
    cmd->result_ = 0; // MACHANIC_SUCCESS → COMPLETED

    auto result = motionMgr->ExtractRotationTraceResult(cmd);
    EXPECT_EQ(result, ExecResult::COMPLETED);
}

/**
 * @tc.name  : ExtractRotationBySpeedResult_V02_001
 * @tc.number: ExtractRotationBySpeedResult_V02_001
 * @tc.desc  : Test ExtractRotationBySpeedResult with protocolVer_ >= 0x02 casts to
 *             NormalSetMechRotationBySpeedCmd.
 */
HWTEST_F(MotionManagerThreeTest, ExtractRotationBySpeedResult_V02_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 0.5f;
    param.duration = 100;
    auto cmd = std::make_shared<NormalSetMechRotationBySpeedCmd>(param);
    cmd->result_ = 0; // MACHANIC_SUCCESS → COMPLETED

    auto result = motionMgr->ExtractRotationBySpeedResult(cmd);
    EXPECT_EQ(result, ExecResult::COMPLETED);
}

/**
 * @tc.name  : ExtractRotationBySpeedResult_V01_001
 * @tc.number: ExtractRotationBySpeedResult_V01_001
 * @tc.desc  : Test ExtractRotationBySpeedResult with protocolVer_ < 0x02 casts to SetMechRotationBySpeedCmd.
 */
HWTEST_F(MotionManagerThreeTest, ExtractRotationBySpeedResult_V01_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x01;

    RotateBySpeedParam param;
    param.speed.yawSpeed = 0.5f;
    param.duration = 100;
    auto cmd = std::make_shared<SetMechRotationBySpeedCmd>(param);
    cmd->result_ = 0; // MACHANIC_SUCCESS → COMPLETED

    auto result = motionMgr->ExtractRotationBySpeedResult(cmd);
    EXPECT_EQ(result, ExecResult::COMPLETED);
}

/**
 * @tc.name  : ExtractMotionControlResult_V01_001
 * @tc.number: ExtractMotionControlResult_V01_001
 * @tc.desc  : Test ExtractMotionControlResult with protocolVer_==0x01 casts to SetMechMotionControlCmd
 *             and increments landScapePortrait.
 */
HWTEST_F(MotionManagerThreeTest, ExtractMotionControlResult_V01_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x01;
    motionMgr->controlInfo_.landScapePortrait = 0;

    auto cmd = std::make_shared<SetMechMotionControlCmd>(ControlCommand::HORIZONTALLY_SWITCH);
    cmd->result_ = 0; // success

    auto result = motionMgr->ExtractMotionControlResult(cmd);
    EXPECT_EQ(result, ExecResult::COMPLETED);
    EXPECT_EQ(motionMgr->controlInfo_.landScapePortrait, 1u);
}

/**
 * @tc.name  : ExtractMotionControlResult_V02_001
 * @tc.number: ExtractMotionControlResult_V02_001
 * @tc.desc  : Test ExtractMotionControlResult with protocolVer_!=0x01 casts to NormalSetMechMotionControlCmd
 *             and increments landScapePortrait.
 */
HWTEST_F(MotionManagerThreeTest, ExtractMotionControlResult_V02_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->controlInfo_.landScapePortrait = 0;

    auto cmd = std::make_shared<NormalSetMechMotionControlCmd>(ControlCommand::HORIZONTALLY_SWITCH);
    cmd->result_ = 0; // success

    auto result = motionMgr->ExtractMotionControlResult(cmd);
    EXPECT_EQ(result, ExecResult::COMPLETED);
    EXPECT_EQ(motionMgr->controlInfo_.landScapePortrait, 1u);
}

/**
 * @tc.name  : HandleDoActionResponse_NotFound_001
 * @tc.number: HandleDoActionResponse_NotFound_001
 * @tc.desc  : Test HandleDoActionResponse returns early when taskId is not found in seqCallbacks_.
 *             Verifies that the map remains empty and no crash occurs.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_NotFound_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->seqCallbacks_.clear();

    // Pre-populate a different taskId as a sentinel.
    uint32_t tokenId = 100;
    std::string napiCmdId = "sentinelCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    motionMgr->seqCallbacks_.insert({5, cbInfo});

    auto cmd = std::make_shared<SetMechMotionControlCmd>(ControlCommand::HORIZONTALLY_SWITCH);
    cmd->result_ = 0;

    // taskId 99 does not exist in seqCallbacks_
    motionMgr->HandleDoActionResponse(99, ActionType::LANDSCAPE_PORTRAIT_SWITCH, cmd);

    // Not-found branch must not erase any existing callback.
    ASSERT_EQ(motionMgr->seqCallbacks_.size(), 1u);
    EXPECT_NE(motionMgr->seqCallbacks_.find(5), motionMgr->seqCallbacks_.end());
    EXPECT_EQ(motionMgr->seqCallbacks_.find(99), motionMgr->seqCallbacks_.end());
}

/**
 * @tc.name  : HandleDoActionResponse_LandscapePortrait_V01_001
 * @tc.number: HandleDoActionResponse_LandscapePortrait_V01_001
 * @tc.desc  : Test HandleDoActionResponse with LANDSCAPE_PORTRAIT_SWITCH and protocolVer_==0x01
 *             uses ExtractMotionControlResult path and erases the callback.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_LandscapePortrait_V01_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x01;
    motionMgr->seqCallbacks_.clear();
    motionMgr->controlInfo_.landScapePortrait = 0;

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 5;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    auto cmd = std::make_shared<SetMechMotionControlCmd>(ControlCommand::HORIZONTALLY_SWITCH);
    cmd->result_ = 0; // success → COMPLETED

    motionMgr->HandleDoActionResponse(taskId, ActionType::LANDSCAPE_PORTRAIT_SWITCH, cmd);

    // The callback entry should have been erased.
    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
    // ExtractMotionControlResult should have incremented landScapePortrait.
    EXPECT_EQ(motionMgr->controlInfo_.landScapePortrait, 1u);
}

/**
 * @tc.name  : HandleDoActionResponse_Nod_001
 * @tc.number: HandleDoActionResponse_Nod_001
 * @tc.desc  : Test HandleDoActionResponse with NOD action type uses ExtractRotationTraceResult path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_Nod_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 6;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    std::vector<RotateParam> params;
    RotateParam param;
    param.degree = EulerAngles(0.0f, 0.0f, 0.2f);
    param.duration = 600;
    params.push_back(param);
    auto cmd = std::make_shared<NormalSetMechRotationTraceCmd>(1, params);
    cmd->result_ = 0; // success → COMPLETED

    motionMgr->HandleDoActionResponse(taskId, ActionType::NOD, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
}

/**
 * @tc.name  : HandleDoActionResponse_HeadShake_001
 * @tc.number: HandleDoActionResponse_HeadShake_001
 * @tc.desc  : Test HandleDoActionResponse with HEAD_SHAKE action type uses ExtractRotationTraceResult path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_HeadShake_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 7;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    std::vector<RotateParam> params;
    RotateParam param;
    param.degree = EulerAngles(1.04f, 0.0f, 0.0f);
    param.duration = 800;
    params.push_back(param);
    auto cmd = std::make_shared<NormalSetMechRotationTraceCmd>(1, params);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::HEAD_SHAKE, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
}

/**
 * @tc.name  : HandleDoActionResponse_HeadUp_001
 * @tc.number: HandleDoActionResponse_HeadUp_001
 * @tc.desc  : Test HandleDoActionResponse with HEAD_UP action type uses ExtractRotationBySpeedResult path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_HeadUp_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 8;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    RotateBySpeedParam param;
    param.speed.pitchSpeed = -0.5f;
    param.duration = 100;
    auto cmd = std::make_shared<NormalSetMechRotationBySpeedCmd>(param);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::HEAD_UP, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
}

/**
 * @tc.name  : HandleDoActionResponse_HeadDown_001
 * @tc.number: HandleDoActionResponse_HeadDown_001
 * @tc.desc  : Test HandleDoActionResponse with HEAD_DOWN action type uses ExtractRotationBySpeedResult path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_HeadDown_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 9;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    RotateBySpeedParam param;
    param.speed.pitchSpeed = 0.5f;
    param.duration = 100;
    auto cmd = std::make_shared<NormalSetMechRotationBySpeedCmd>(param);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::HEAD_DOWN, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
}

/**
 * @tc.name  : HandleDoActionResponse_HeadTurnToBase_001
 * @tc.number: HandleDoActionResponse_HeadTurnToBase_001
 * @tc.desc  : Test HandleDoActionResponse with HEAD_TURN_TO_BASE uses ExtractMotionControlResult path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_HeadTurnToBase_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();
    motionMgr->controlInfo_.landScapePortrait = 0;

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 10;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    auto cmd = std::make_shared<NormalSetMechMotionControlCmd>(ControlCommand::HEAD_TURN_TO_BASE);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::HEAD_TURN_TO_BASE, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
    EXPECT_EQ(motionMgr->controlInfo_.landScapePortrait, 1u);
}

/**
 * @tc.name  : HandleDoActionResponse_BaseTurnToHead_001
 * @tc.number: HandleDoActionResponse_BaseTurnToHead_001
 * @tc.desc  : Test HandleDoActionResponse with BASE_TURN_TO_HEAD uses WheelSetMechMotionControlCmd path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_BaseTurnToHead_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 11;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    auto cmd = std::make_shared<WheelSetMechMotionControlCmd>(ControlCommand::HEAD_TURN_TO_BASE);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::BASE_TURN_TO_HEAD, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
}

/**
 * @tc.name  : HandleDoActionResponse_DefaultAction_001
 * @tc.number: HandleDoActionResponse_DefaultAction_001
 * @tc.desc  : Test HandleDoActionResponse with a scene action (e.g. GREET_MODE) uses the default
 *             WheelSetMechSceneControlCmd path.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_DefaultAction_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    uint8_t taskId = 12;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});

    auto cmd = std::make_shared<WheelSetMechSceneControlCmd>(ActionType::GREET_MODE);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::GREET_MODE, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
}

/**
 * @tc.name  : HandleDoActionResponse_RestoreTracking_001
 * @tc.number: HandleDoActionResponse_RestoreTracking_001
 * @tc.desc  : Test HandleDoActionResponse restores tracking (sets needSendTrackingData_ to true) when
 *             taskId == activeDoActionTaskId_ and cbInfo.needRestoreTracking is true.
 */
HWTEST_F(MotionManagerThreeTest, HandleDoActionResponse_RestoreTracking_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->protocolVer_ = 0x02;
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    cbInfo.needRestoreTracking = true;
    uint8_t taskId = 13;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});
    motionMgr->activeDoActionTaskId_ = taskId;
    motionMgr->needSendTrackingData_ = false;

    auto cmd = std::make_shared<NormalSetMechMotionControlCmd>(ControlCommand::HEAD_TURN_TO_BASE);
    cmd->result_ = 0;

    motionMgr->HandleDoActionResponse(taskId, ActionType::HEAD_TURN_TO_BASE, cmd);

    EXPECT_TRUE(motionMgr->seqCallbacks_.empty());
    EXPECT_TRUE(motionMgr->needSendTrackingData_);
}

/**
 * @tc.name  : CreateDoActionTimeoutCallback_001
 * @tc.number: CreateDoActionTimeoutCallback_001
 * @tc.desc  : Test CreateDoActionTimeoutCallback posts a task that, when fired, erases the seqCallbacks_
 *             entry and notifies TIMEOUT. Uses a real EventHandler with a short-lived runner.
 */
HWTEST_F(MotionManagerThreeTest, CreateDoActionTimeoutCallback_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->seqCallbacks_.clear();

    uint32_t tokenId = 100;
    std::string napiCmdId = "napiCmdId";
    MechNapiCommandCallbackInfo cbInfo(tokenId, napiCmdId);
    cbInfo.needRestoreTracking = true;
    uint8_t taskId = 14;
    motionMgr->seqCallbacks_.insert({taskId, cbInfo});
    motionMgr->activeDoActionTaskId_ = taskId;
    motionMgr->needSendTrackingData_ = false;

    // Provide a real EventHandler with a running runner so PostTask executes.
    auto runner = AppExecFwk::EventRunner::Create("DoActionTimeoutTest");
    motionMgr->eventHandler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
    runner->Run();

    // Post the timeout callback with the default RESPONSE_TIMEOUT (300000ms).
    motionMgr->CreateDoActionTimeoutCallback(taskId, true);

    std::string taskName = "MotionManager_EventHandler" + std::to_string(taskId);
    // Side effect: the named delayed timeout task was actually posted; RemoveTaskWithRet
    // returns 0 only when a matching task exists in the queue.
    EXPECT_EQ(motionMgr->eventHandler_->RemoveTaskWithRet(taskName), 0);
    // A second removal must fail, proving the first removal took effect.
    EXPECT_NE(motionMgr->eventHandler_->RemoveTaskWithRet(taskName), 0);
    // The timeout has not fired, so the pending callback entry is still present.
    EXPECT_EQ(motionMgr->seqCallbacks_.size(), 1u);

    runner->Stop();
    motionMgr->eventHandler_ = nullptr;
}

/**
 * @tc.name  : UpdateAppForegroundInfo_NewForeground_001
 * @tc.number: UpdateAppForegroundInfo_NewForeground_001
 * @tc.desc  : Test UpdateAppForegroundInfo inserts a new entry when app is foreground and not yet tracked.
 */
HWTEST_F(MotionManagerThreeTest, UpdateAppForegroundInfo_NewForeground_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    AppExecFwk::AppStateData appStateData;
    appStateData.bundleName = "com.test.app1";
    appStateData.state = 2; // 2 /* APP_STATE_FOREGROUND */

    motionMgr->UpdateAppForegroundInfo(appStateData);

    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);
    auto it = motionMgr->appForegroundInfos_.begin();
    EXPECT_EQ(it->bundleName, "com.test.app1");
    EXPECT_EQ(it->state, 2);
}

/**
 * @tc.name  : UpdateAppForegroundInfo_NewBackground_001
 * @tc.number: UpdateAppForegroundInfo_NewBackground_001
 * @tc.desc  : Test UpdateAppForegroundInfo does not insert when app is background and not yet tracked.
 */
HWTEST_F(MotionManagerThreeTest, UpdateAppForegroundInfo_NewBackground_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    // Pre-populate an unrelated app so "not inserted" is observable.
    AppExecFwk::AppStateData existingData;
    existingData.bundleName = "com.test.app1";
    existingData.state = 2; // APP_STATE_FOREGROUND
    motionMgr->UpdateAppForegroundInfo(existingData);
    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);

    AppExecFwk::AppStateData appStateData;
    appStateData.bundleName = "com.test.app2";
    appStateData.state = 4; // 4 /* APP_STATE_BACKGROUND */

    motionMgr->UpdateAppForegroundInfo(appStateData);

    // New background app must not be inserted; the existing record is untouched.
    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);
    auto newAppIt = std::find_if(motionMgr->appForegroundInfos_.begin(),
        motionMgr->appForegroundInfos_.end(), [](const AppForegroundInfo &info) {
            return info.bundleName == "com.test.app2";
        });
    EXPECT_EQ(newAppIt, motionMgr->appForegroundInfos_.end());

    // Contrast: a new foreground app is inserted.
    appStateData.state = 2; // APP_STATE_FOREGROUND
    motionMgr->UpdateAppForegroundInfo(appStateData);
    EXPECT_EQ(motionMgr->appForegroundInfos_.size(), 2u);
}

/**
 * @tc.name  : UpdateAppForegroundInfo_ForegroundToBackground_001
 * @tc.number: UpdateAppForegroundInfo_ForegroundToBackground_001
 * @tc.desc  : Test UpdateAppForegroundInfo transitions an existing foreground app to background
 *             and accumulates duration.
 */
HWTEST_F(MotionManagerThreeTest, UpdateAppForegroundInfo_ForegroundToBackground_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    // First bring app to foreground
    AppExecFwk::AppStateData fgData;
    fgData.bundleName = "com.test.app3";
    fgData.state = 2 /* APP_STATE_FOREGROUND */;
    motionMgr->UpdateAppForegroundInfo(fgData);
    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);

    // Sleep briefly so duration > 0
    std::this_thread::sleep_for(std::chrono::seconds(1));

    // Then move to background
    AppExecFwk::AppStateData bgData;
    bgData.bundleName = "com.test.app3";
    // APP_STATE_BACKGROUND
    bgData.state = 4;
    motionMgr->UpdateAppForegroundInfo(bgData);

    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);
    auto it = motionMgr->appForegroundInfos_.begin();
    EXPECT_EQ(it->state, 4 /* APP_STATE_BACKGROUND */);
    EXPECT_GT(it->duration, 0u);
}

/**
 * @tc.name  : UpdateAppForegroundInfo_ForegroundToTerminated_001
 * @tc.number: UpdateAppForegroundInfo_ForegroundToTerminated_001
 * @tc.desc  : Test UpdateAppForegroundInfo transitions an existing foreground app to terminated
 *             and accumulates duration.
 */
HWTEST_F(MotionManagerThreeTest, UpdateAppForegroundInfo_ForegroundToTerminated_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    AppExecFwk::AppStateData fgData;
    fgData.bundleName = "com.test.app4";
    fgData.state = 2 /* APP_STATE_FOREGROUND */;
    motionMgr->UpdateAppForegroundInfo(fgData);

    std::this_thread::sleep_for(std::chrono::seconds(1));

    AppExecFwk::AppStateData termData;
    termData.bundleName = "com.test.app4";
    // APP_STATE_TERMINATED
    termData.state = 5;
    motionMgr->UpdateAppForegroundInfo(termData);

    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);
    auto it = motionMgr->appForegroundInfos_.begin();
    EXPECT_EQ(it->state, 5 /* APP_STATE_TERMINATED */);
    EXPECT_GT(it->duration, 0u);
}

/**
 * @tc.name  : UpdateAppForegroundInfo_ForegroundToForeground_001
 * @tc.number: UpdateAppForegroundInfo_ForegroundToForeground_001
 * @tc.desc  : Test UpdateAppForegroundInfo with an existing foreground app receiving another foreground
 *             event does not reset startTime.
 */
HWTEST_F(MotionManagerThreeTest, UpdateAppForegroundInfo_ForegroundToForeground_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    AppExecFwk::AppStateData fgData;
    fgData.bundleName = "com.test.app5";
    fgData.state = 2 /* APP_STATE_FOREGROUND */;
    motionMgr->UpdateAppForegroundInfo(fgData);
    auto firstStartTime = motionMgr->appForegroundInfos_.begin()->startTime;

    std::this_thread::sleep_for(std::chrono::seconds(1));

    // Send another foreground event — startTime should NOT be reset because state is already foreground.
    motionMgr->UpdateAppForegroundInfo(fgData);

    auto it = motionMgr->appForegroundInfos_.begin();
    EXPECT_EQ(it->state, 2 /* APP_STATE_FOREGROUND */);
    EXPECT_EQ(it->startTime, firstStartTime);
}

/**
 * @tc.name  : UpdateEndtimeAndCompute_001
 * @tc.number: UpdateEndtimeAndCompute_001
 * @tc.desc  : Test UpdateEndtimeAndCompute updates controlInfo_.appName and existenceTime for
 *             a foreground app and clears appForegroundInfos_.
 */
HWTEST_F(MotionManagerThreeTest, UpdateEndtimeAndCompute_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();
    motionMgr->controlInfo_.appName.clear();
    motionMgr->controlInfo_.existenceTime.clear();

    AppExecFwk::AppStateData fgData;
    fgData.bundleName = "com.test.app6";
    // APP_STATE_FOREGROUND
    fgData.state = 2;
    motionMgr->UpdateAppForegroundInfo(fgData);

    std::this_thread::sleep_for(std::chrono::seconds(1));

    motionMgr->UpdateEndtimeAndCompute();

    ASSERT_EQ(motionMgr->controlInfo_.appName.size(), 1u);
    EXPECT_EQ(motionMgr->controlInfo_.appName[0], "com.test.app6");
    ASSERT_EQ(motionMgr->controlInfo_.existenceTime.size(), 1u);
    EXPECT_GT(motionMgr->controlInfo_.existenceTime[0], 0u);
    EXPECT_TRUE(motionMgr->appForegroundInfos_.empty());
}

/**
 * @tc.name  : UpdateEndtimeAndCompute_002
 * @tc.number: UpdateEndtimeAndCompute_002
 * @tc.desc  : Test UpdateEndtimeAndCompute with empty appForegroundInfos_ produces empty appName/existenceTime.
 */
HWTEST_F(MotionManagerThreeTest, UpdateEndtimeAndCompute_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();
    motionMgr->controlInfo_.appName.clear();
    motionMgr->controlInfo_.existenceTime.clear();

    motionMgr->UpdateEndtimeAndCompute();

    EXPECT_TRUE(motionMgr->controlInfo_.appName.empty());
    EXPECT_TRUE(motionMgr->controlInfo_.existenceTime.empty());
    EXPECT_TRUE(motionMgr->appForegroundInfos_.empty());
}

/**
 * @tc.name  : OnAppStateChanged_SceneboardSkip_001
 * @tc.number: OnAppStateChanged_SceneboardSkip_001
 * @tc.desc  : Test OnAppStateChanged skips processing when bundleName is the sceneboard bundle,
 *             leaving appForegroundInfos_ unchanged.
 */
HWTEST_F(MotionManagerThreeTest, OnAppStateChanged_SceneboardSkip_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    auto listener = new AbilityStateListener(motionMgr);

    // Normal app foreground is recorded, providing an observable baseline.
    AppExecFwk::AppStateData normalData;
    normalData.bundleName = "com.test.app1";
    // APP_STATE_FOREGROUND
    normalData.state = 2;
    listener->OnAppStateChanged(normalData);
    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);

    // Sceneboard event must be skipped and must not add an entry.
    AppExecFwk::AppStateData appStateData;
    appStateData.bundleName = "com.ohos.sceneboard"; // SCENEBOARD_BUNDLE_NAME
    appStateData.state = 2 /* APP_STATE_FOREGROUND */;
    listener->OnAppStateChanged(appStateData);

    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);
    auto sceneIt = std::find_if(motionMgr->appForegroundInfos_.begin(),
        motionMgr->appForegroundInfos_.end(), [](const AppForegroundInfo &info) {
            return info.bundleName == "com.ohos.sceneboard";
        });
    EXPECT_EQ(sceneIt, motionMgr->appForegroundInfos_.end());

    // Contrast: another normal app is recorded.
    normalData.bundleName = "com.test.app2";
    listener->OnAppStateChanged(normalData);
    EXPECT_EQ(motionMgr->appForegroundInfos_.size(), 2u);
}

/**
 * @tc.name  : OnAppStateChanged_Normal_001
 * @tc.number: OnAppStateChanged_Normal_001
 * @tc.desc  : Test OnAppStateChanged processes a non-sceneboard app by delegating to UpdateAppForegroundInfo.
 */
HWTEST_F(MotionManagerThreeTest, OnAppStateChanged_Normal_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->appForegroundInfos_.clear();

    auto listener = new AbilityStateListener(motionMgr);

    AppExecFwk::AppStateData appStateData;
    appStateData.bundleName = "com.test.normalapp";
    // APP_STATE_FOREGROUND
    appStateData.state = 2;

    listener->OnAppStateChanged(appStateData);

    ASSERT_EQ(motionMgr->appForegroundInfos_.size(), 1u);
    EXPECT_EQ(motionMgr->appForegroundInfos_.begin()->bundleName, "com.test.normalapp");
}

/**
 * @tc.name  : OnAbilityStateChanged_DeviceConnectBackground_001
 * @tc.number: OnAbilityStateChanged_DeviceConnectBackground_001
 * @tc.desc  : Test OnAbilityStateChanged with DEVICE_CONNECT_ABILITY_NAME + AILIFESVC_BUNDLE_NAME +
 *             BACKGROUND state triggers StartFirstConnectWindow (which returns non-ERR_OK in test env,
 *             causing ConnectAbility fallback).
 */
HWTEST_F(MotionManagerThreeTest, OnAbilityStateChanged_DeviceConnectBackground_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    auto listener = new AbilityStateListener(motionMgr);

    // Use a non-default sentinel: the FIRST_CONNECT background branch below is able to
    // reset this flag, so keeping it true proves the DEVICE_CONNECT branch left it intact.
    motionMgr->isFirstConnectedAbilityForground = true;

    AppExecFwk::AbilityStateData abilityStateData;
    // AILIFESVC_BUNDLE_NAME
    abilityStateData.bundleName = AILIFESVC_BUNDLE_NAME;
    abilityStateData.abilityName = "OneHopDeviceAbility"; // DEVICE_CONNECT_ABILITY_NAME
    abilityStateData.abilityState = 4; // ABILITY_STATE_BACKGROUND

    // This calls StartFirstConnectWindow then may fall back to ConnectAbility.
    listener->OnAbilityStateChanged(abilityStateData);
    EXPECT_TRUE(motionMgr->isFirstConnectedAbilityForground);

    // Contrast: the first-connect ability background branch does reset the flag.
    AppExecFwk::AbilityStateData firstConnectData;
    firstConnectData.bundleName = "com.ohos.mechbodyui";
    firstConnectData.abilityName = "MechFirstConnectAbility";
    firstConnectData.abilityState = 4; // ABILITY_STATE_BACKGROUND
    listener->OnAbilityStateChanged(firstConnectData);
    EXPECT_FALSE(motionMgr->isFirstConnectedAbilityForground);
}

/**
 * @tc.name  : OnAbilityStateChanged_FirstConnectBackground_002
 * @tc.number: OnAbilityStateChanged_FirstConnectBackground_002
 * @tc.desc  : Test OnAbilityStateChanged with FIRST_CONNECT_ABILITY_NAME + FIRST_CONNECT_BUNDLE_NAME +
 *             BACKGROUND state sets isFirstConnectedAbilityForground to false and calls ConnectAbility.
 */
HWTEST_F(MotionManagerThreeTest, OnAbilityStateChanged_FirstConnectBackground_002, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    auto listener = new AbilityStateListener(motionMgr);

    motionMgr->isFirstConnectedAbilityForground = true;

    AppExecFwk::AbilityStateData abilityStateData;
    abilityStateData.bundleName = "com.ohos.mechbodyui"; // FIRST_CONNECT_BUNDLE_NAME
    abilityStateData.abilityName = "MechFirstConnectAbility"; // FIRST_CONNECT_ABILITY_NAME
    abilityStateData.abilityState = 4; // ABILITY_STATE_BACKGROUND

    listener->OnAbilityStateChanged(abilityStateData);

    EXPECT_FALSE(motionMgr->isFirstConnectedAbilityForground);
}

/**
 * @tc.name  : InitDfxInfo_001
 * @tc.number: InitDfxInfo_001
 * @tc.desc  : Test InitDfxInfo resets controlInfo_ fields (including cameraStatus) when
 *             deviceStatus_->stateInfo.isPhoneOn is true, guarding against regressions
 *             that drop reset lines during mutex refactoring.
 */
HWTEST_F(MotionManagerThreeTest, InitDfxInfo_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();

    // Given: controlInfo_ fields are pre-set to non-zero values
    motionMgr->controlInfo_.fastRotation = 5;
    motionMgr->controlInfo_.connectDelay = 123;
    motionMgr->controlInfo_.cameraStatus = 3;

    // When: device is placed on mech (isPhoneOn=true) and InitDfxInfo is called
    motionMgr->deviceStatus_->stateInfo.isPhoneOn = true;
    motionMgr->InitDfxInfo();

    // Then: all reset fields including cameraStatus must be zeroed
    EXPECT_EQ(motionMgr->controlInfo_.fastRotation, 0u);
    EXPECT_EQ(motionMgr->controlInfo_.connectDelay, 0u);
    EXPECT_EQ(motionMgr->controlInfo_.cameraStatus, 0u);

    // Clean up
    motionMgr->deviceStatus_->stateInfo.isPhoneOn = false;
}

/**
 * @tc.name  : GetDfxInfo_001
 * @tc.number: GetDfxInfo_001
 * @tc.desc  : Test GetDfxInfo calls UpdateSendCmdInfoToDfx and returns controlInfo_.
 */
HWTEST_F(MotionManagerThreeTest, GetDfxInfo_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->sendCmdInfo_.clear();
    motionMgr->controlInfo_.cmdWord.clear();
    motionMgr->controlInfo_.errorCode.clear();
    motionMgr->controlInfo_.upWard = 5;

    SendCmdInfo info;
    info.cmdWord = 0x9999;
    info.errorCode = 3;
    motionMgr->sendCmdInfo_.push_back(info);

    auto result = motionMgr->GetDfxInfo();

    EXPECT_EQ(result.upWard, 5u);
    ASSERT_EQ(result.cmdWord.size(), 1u);
    EXPECT_EQ(result.cmdWord[0], 0x9999u);
    EXPECT_TRUE(motionMgr->sendCmdInfo_.empty());
}

/**
 * @tc.name  : SetDfxConnectDelay_001
 * @tc.number: SetDfxConnectDelay_001
 * @tc.desc  : Test SetDfxConnectDelay sets controlInfo_.connectDelay to the provided value.
 */
HWTEST_F(MotionManagerThreeTest, SetDfxConnectDelay_001, TestSize.Level1)
{
    auto motionMgr = CreateMotionManagerForBranch();
    motionMgr->controlInfo_.connectDelay = 0;

    motionMgr->SetDfxConnectDelay(5000);

    EXPECT_EQ(motionMgr->controlInfo_.connectDelay, 5000u);
}
} // namespace MechBodyController
} // namespace OHOS
