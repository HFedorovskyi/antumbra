#ifndef ANTUMBRA_PREFS_H
#define ANTUMBRA_PREFS_H

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

/*
 * All PreferenceBundle classes (AntumbraRootListController, AntumbraAppListController)
 * are registered at constructor time via objc_allocateClassPair() with zero static
 * @implementation records or CFConstantString literals, avoiding Procursus clang-16
 * missing BIND_AUTH relocations on arm64e (iOS 16-18).
 */

@interface NSObject (AntumbraPrefsRuntime)
+ (instancetype)preferenceSpecifierNamed:(NSString *)title
                                  target:(id)target
                                     set:(SEL)set
                                     get:(SEL)get
                                  detail:(Class)detail
                                    cell:(NSInteger)cell
                                    edit:(Class)edit;
+ (instancetype)groupSpecifierWithName:(NSString *)name;
- (void)setProperty:(id)property forKey:(NSString *)key;
- (void)setValues:(NSArray *)values titles:(NSArray *)titles;
- (void)setButtonAction:(SEL)action;
- (void)setSpecifiers:(NSArray *)specifiers;
- (void)showController:(UIViewController *)controller animate:(BOOL)animate;
- (id)defaultWorkspace;
- (NSArray *)allInstalledApplications;
- (NSString *)applicationIdentifier;
- (NSString *)applicationType;
- (NSURL *)bundleURL;
- (NSURL *)dataContainerURL;
- (NSString *)localizedName;
@end

#endif
