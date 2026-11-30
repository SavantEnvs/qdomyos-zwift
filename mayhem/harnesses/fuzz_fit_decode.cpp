// FIT decoder bundled in src/fit-sdk, driven the way the app reads user-loaded/downloaded FIT
// files: workoutimport::loadFit (CheckIntegrity, rewind, Read) and qfit::open
// (Read with a MesgBroadcaster that dispatches every decoded message to typed listeners).
#include <cstdint>
#include <sstream>
#include <string>
#include "fit_decode.hpp"
#include "fit_mesg_broadcaster.hpp"
#include "fit_developer_field_description.hpp"

namespace {
class Listener : public fit::MesgListener,
                 public fit::DeveloperFieldDescriptionListener,
                 public fit::RecordMesgListener,
                 public fit::SessionMesgListener,
                 public fit::FileIdMesgListener,
                 public fit::WorkoutStepMesgListener,
                 public fit::WorkoutMesgListener {
  public:
    double acc = 0;
    void OnMesg(fit::Mesg &mesg) override {
        for (FIT_UINT16 i = 0; i < mesg.GetNumFields(); i++) {
            fit::Field *f = mesg.GetFieldByIndex(i);
            for (FIT_UINT8 j = 0; j < f->GetNumValues(); j++) {
                acc += f->GetFLOAT64Value(j);
                std::wstring s = f->GetSTRINGValue(j);
                acc += s.size();
            }
        }
    }
    void OnDeveloperFieldDescription(const fit::DeveloperFieldDescription &desc) override {
        acc += desc.GetFieldDefinitionNumber();
    }
    void OnMesg(fit::RecordMesg &m) override {
        if (m.IsHeartRateValid()) acc += m.GetHeartRate();
        if (m.IsSpeedValid()) acc += m.GetSpeed();
        if (m.IsPowerValid()) acc += m.GetPower();
    }
    void OnMesg(fit::SessionMesg &m) override {
        if (m.IsSportValid()) acc += m.GetSport();
        if (m.IsTotalElapsedTimeValid()) acc += m.GetTotalElapsedTime();
    }
    void OnMesg(fit::FileIdMesg &m) override {
        if (m.IsTypeValid()) acc += m.GetType();
    }
    void OnMesg(fit::WorkoutStepMesg &m) override {
        if (m.IsDurationTypeValid()) acc += m.GetDurationType();
        if (m.IsTargetValueValid()) acc += m.GetTargetValue();
        std::wstring n = m.GetWktStepName();
        acc += n.size();
    }
    void OnMesg(fit::WorkoutMesg &m) override {
        if (m.IsNumValidStepsValid()) acc += m.GetNumValidSteps();
    }
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::string bytes(reinterpret_cast<const char *>(data), size);
    try {
        std::istringstream stream(bytes, std::ios::in | std::ios::binary);
        fit::Decode check;
        check.CheckIntegrity(stream);
    } catch (const std::exception &) {
    }
    try {
        std::istringstream stream(bytes, std::ios::in | std::ios::binary);
        fit::Decode decode;
        fit::MesgBroadcaster broadcaster;
        Listener listener;
        broadcaster.AddListener((fit::FileIdMesgListener &)listener);
        broadcaster.AddListener((fit::RecordMesgListener &)listener);
        broadcaster.AddListener((fit::SessionMesgListener &)listener);
        broadcaster.AddListener((fit::WorkoutStepMesgListener &)listener);
        broadcaster.AddListener((fit::WorkoutMesgListener &)listener);
        broadcaster.AddListener((fit::MesgListener &)listener);
        decode.Read(&stream, &broadcaster, &broadcaster, &listener);
    } catch (const std::exception &) {
        // fit::RuntimeException is the decoder's documented rejection of malformed files
        // (qfit::open / workoutimport::loadFit catch it the same way).
    }
    return 0;
}
